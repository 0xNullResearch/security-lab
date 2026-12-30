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
    "Content-Security-Policy": "default-src 'self'",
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
