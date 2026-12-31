from __future__ import annotations

import json
import threading
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tools.http_headers_audit import (
    AuditError,
    audit,
    evaluate_headers,
    main,
    validate_url,
)

SECURE_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib callback name
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/secure")
            self.end_headers()
            return

        self.send_response(404 if self.path == "/missing-page" else 200)
        if self.path in {"/secure", "/redirect"}:
            for name, value in SECURE_HEADERS.items():
                self.send_header(name, value)
        if self.path == "/cookie":
            self.send_header("Set-Cookie", "session=lab; Path=/")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def lab_url() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "https://user:password@example.com",
        "https:///missing-host",
        "http://127.0.0.1:8000",
        "http://[::1]:8000",
    ],
)
def test_validate_url_rejects_unsafe_targets(url: str) -> None:
    with pytest.raises(AuditError):
        validate_url(url)


def test_validate_url_allows_explicit_loopback_lab() -> None:
    assert validate_url("http://127.0.0.1:8000", allow_private=True).startswith("http://")


def test_audit_secure_baseline_and_redirect(lab_url: str) -> None:
    result = audit(f"{lab_url}/redirect", allow_private=True)

    assert result.status_code == 200
    assert result.final_url.endswith("/secure")
    assert not [item for item in result.findings if item.severity in {"high", "medium", "low"}]


def test_audit_reports_missing_headers(lab_url: str) -> None:
    result = audit(lab_url, allow_private=True)
    rules = {item.rule for item in result.findings}

    assert "content_security_policy" in rules
    assert "x_content_type_options" in rules
    assert "strict_transport_security" not in rules


def test_audit_http_error_still_returns_headers(lab_url: str) -> None:
    result = audit(f"{lab_url}/missing-page", allow_private=True)

    assert result.status_code == 404
    assert result.findings


def test_cookie_flags_are_reviewed(lab_url: str) -> None:
    result = audit(f"{lab_url}/cookie", allow_private=True)
    rules = {item.rule for item in result.findings}

    assert "cookie_httponly" in rules
    assert "cookie_samesite" in rules
    assert "cookie_secure" not in rules


def test_https_hsts_and_unsafe_eval() -> None:
    headers = Message()
    headers["Content-Security-Policy"] = "script-src 'unsafe-eval'"
    headers["Set-Cookie"] = "session=value; SameSite=None"

    findings = evaluate_headers("https://example.com", 200, headers)
    rules = {item.rule for item in findings}

    assert "strict_transport_security" in rules
    assert "csp_unsafe_eval" in rules
    assert "cookie_secure" in rules


def test_json_output_and_failure_threshold(
    lab_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main([lab_url, "--allow-private", "--json", "--fail-on", "medium"])
    output = capsys.readouterr().out

    assert exit_code == 1
    assert json.loads(output)["status_code"] == 200


def test_invalid_timeout_is_clean_error(lab_url: str) -> None:
    with pytest.raises(AuditError, match="Timeout"):
        audit(lab_url, timeout=61, allow_private=True)


def test_cli_saves_and_compares_an_unchanged_baseline(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = f"{lab_url}/secure"
    baseline = tmp_path / "baseline.json"

    save_exit = main([target, "--allow-private", "--json", "--save-baseline", str(baseline)])
    saved_output = json.loads(capsys.readouterr().out)
    compare_exit = main(
        [
            target,
            "--allow-private",
            "--json",
            "--baseline",
            str(baseline),
            "--fail-on-new",
            "medium",
        ]
    )
    compared_output = json.loads(capsys.readouterr().out)

    assert save_exit == 0
    assert "baseline" not in saved_output
    assert compare_exit == 0
    assert compared_output["baseline"]["summary"]["new"] == 0
    assert compared_output["baseline"]["summary"]["resolved"] == 0
    assert compared_output["baseline"]["summary"]["changed"] == 0


def test_cli_fail_on_new_ignores_resolved_but_detects_new_findings(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / "baseline.json"
    assert main([lab_url, "--allow-private", "--save-baseline", str(baseline)]) == 0
    capsys.readouterr()
    baseline_payload = json.loads(baseline.read_text(encoding="utf-8"))
    baseline_payload["findings"] = []
    baseline.write_text(json.dumps(baseline_payload), encoding="utf-8")

    new_exit = main(
        [
            lab_url,
            "--allow-private",
            "--json",
            "--baseline",
            str(baseline),
            "--save-baseline",
            str(baseline),
            "--fail-on-new",
            "medium",
        ]
    )
    new_output = json.loads(capsys.readouterr().out)
    baseline_payload = json.loads(baseline.read_text(encoding="utf-8"))
    baseline_payload["findings"].append(
        {
            "rule": "retired_test_rule",
            "severity": "high",
            "title": "Retired synthetic finding",
            "evidence": "Synthetic test fixture",
            "remediation": "No action required",
        }
    )
    baseline.write_text(json.dumps(baseline_payload), encoding="utf-8")
    resolved_exit = main(
        [
            lab_url,
            "--allow-private",
            "--json",
            "--baseline",
            str(baseline),
            "--fail-on-new",
            "medium",
        ]
    )
    resolved_output = json.loads(capsys.readouterr().out)

    assert new_exit == 1
    assert any(item["rule"] == "content_security_policy" for item in new_output["baseline"]["new"])
    assert resolved_exit == 0
    assert resolved_output["baseline"]["summary"]["new"] == 0
    assert resolved_output["baseline"]["summary"]["resolved"] > 0


def test_cli_text_output_contains_baseline_diff(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = f"{lab_url}/secure"
    baseline = tmp_path / "baseline.json"
    assert main([target, "--allow-private", "--save-baseline", str(baseline)]) == 0
    capsys.readouterr()

    assert main([target, "--allow-private", "--baseline", str(baseline)]) == 0
    output = capsys.readouterr().out

    assert "Baseline diff:" in output
    assert "Unchanged:" in output


def test_fail_on_new_requires_a_baseline_without_making_a_request(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["https://example.com", "--fail-on-new", "medium"])

    assert exit_code == 2
    assert "--fail-on-new requires --baseline" in capsys.readouterr().err


def test_cli_writes_sarif_while_preserving_json_stdout(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    sarif_path = tmp_path / "report.sarif"

    exit_code = main(
        [
            lab_url,
            "--allow-private",
            "--json",
            "--sarif",
            str(sarif_path),
            "--sarif-location",
            "examples/nginx-headers.conf",
        ]
    )
    json_output = json.loads(capsys.readouterr().out)
    sarif_output = json.loads(sarif_path.read_text(encoding="utf-8"))

    assert exit_code == 0
    assert json_output["status_code"] == 200
    assert sarif_output["version"] == "2.1.0"
    assert sarif_output["runs"][0]["results"]
    location = sarif_output["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "examples/nginx-headers.conf"


def test_sarif_location_requires_sarif_without_making_a_request(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["https://example.com", "--sarif-location", "deploy/nginx.conf"])

    assert exit_code == 2
    assert "--sarif-location requires --sarif" in capsys.readouterr().err


def test_cli_writes_escaped_markdown_summary(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    summary = tmp_path / "summary.md"

    exit_code = main([f"{lab_url}/secure", "--allow-private", "--json", "--summary", str(summary)])
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert payload["status_code"] == 200
    assert "## HTTP security-header audit" in summary.read_text(encoding="utf-8")


def test_report_failure_does_not_create_a_baseline(
    lab_url: str, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / "baseline.json"
    summary_target = tmp_path / "existing.md"
    summary_target.write_text("previous", encoding="utf-8")
    summary_link = tmp_path / "summary.md"
    summary_link.symlink_to(summary_target)

    exit_code = main(
        [
            lab_url,
            "--allow-private",
            "--save-baseline",
            str(baseline),
            "--summary",
            str(summary_link),
        ]
    )

    assert exit_code == 2
    assert not baseline.exists()
    assert summary_target.read_text(encoding="utf-8") == "previous"
    assert "symbolic-link summary" in capsys.readouterr().err


def test_invalid_baseline_age_is_rejected_without_network_access(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["https://example.com", "--baseline-max-age", "0"])

    assert exit_code == 2
    assert "--baseline-max-age must be between 1 and 365" in capsys.readouterr().err
