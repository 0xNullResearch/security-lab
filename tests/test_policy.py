from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from examples.local_demo import DemoHandler
from tools.batch_audit import load_targets
from tools.batch_audit import main as batch_main
from tools.findings_baseline import Finding
from tools.http_headers_audit import AuditResult
from tools.http_headers_audit import main as audit_main
from tools.policy import PolicyError, apply_policy, load_policy
from tools.policy_cli import main as policy_main

NOW = datetime(2026, 12, 31, tzinfo=UTC)


@pytest.fixture(scope="module")
def demo_url() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def write_policy(path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


def override(action: str = "suppress", **extra: object) -> dict[str, object]:
    return {
        "action": action,
        "reason": "Documented test exception",
        "expires": "2027-01-31",
        **extra,
    }


def result(target: str = "https://example.com") -> AuditResult:
    return AuditResult(
        target,
        target,
        200,
        [
            Finding("technology_disclosure", "info", "Server", "Server: test", "Remove it"),
            Finding("content_security_policy", "medium", "CSP", "Missing", "Add it"),
        ],
    )


def test_policy_applies_global_and_exact_target_overrides(tmp_path) -> None:
    path = tmp_path / "policy.json"
    write_policy(
        path,
        {
            "schema_version": 1,
            "rules": {"technology_disclosure": override()},
            "targets": {
                "https://example.com": {
                    "rules": {"content_security_policy": override("report", severity="high")}
                }
            },
        },
    )
    policy = load_policy(path, now=NOW)

    selected = apply_policy(result(), policy)
    other = apply_policy(result("https://other.example"), policy)

    assert [(item.rule, item.severity) for item in selected.findings] == [
        ("content_security_policy", "high")
    ]
    assert selected.policy == {"suppressed": 1, "severity_overrides": 1}
    assert [(item.rule, item.severity) for item in other.findings] == [
        ("content_security_policy", "medium")
    ]
    assert other.policy == {"suppressed": 1, "severity_overrides": 0}


@pytest.mark.parametrize(
    "payload,message",
    [
        ({"schema_version": 1, "rules": {"unknown": override()}}, "Unknown rule"),
        (
            {
                "schema_version": 1,
                "rules": {"content_security_policy": override(severity="high")},
            },
            "cannot override severity",
        ),
        (
            {
                "schema_version": 1,
                "rules": {
                    "content_security_policy": {
                        "action": "suppress",
                        "reason": "",
                        "expires": "2027-01-31",
                    }
                },
            },
            "reason",
        ),
        (
            {
                "schema_version": 1,
                "rules": {"content_security_policy": override("delete")},
            },
            "action must be report or suppress",
        ),
        (
            {
                "schema_version": 1,
                "rules": {"content_security_policy": override([])},
            },
            "action must be report or suppress",
        ),
        (
            {
                "schema_version": 1,
                "rules": {"content_security_policy": override("report", severity=[])},
            },
            "unsupported severity",
        ),
        (
            {
                "schema_version": 1,
                "targets": {"*": {"rules": {"content_security_policy": override()}}},
            },
            "exact HTTP\\(S\\) URL",
        ),
        (
            {
                "schema_version": 1,
                "rules": {"content_security_policy": override(expires="2026-12-31")},
            },
            "expired",
        ),
        (
            {
                "schema_version": 1,
                "rules": {"content_security_policy": override(expires="2027-02-30")},
            },
            "invalid expiration",
        ),
    ],
)
def test_invalid_or_expired_policy_is_rejected(tmp_path, payload, message) -> None:
    path = tmp_path / "policy.json"
    write_policy(path, payload)

    with pytest.raises(PolicyError, match=message) if message else pytest.raises(PolicyError):
        load_policy(path, now=NOW)


def test_duplicate_policy_keys_are_rejected(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(
        '{"schema_version":1,"rules":{},"rules":{}}',
        encoding="utf-8",
    )

    with pytest.raises(PolicyError, match="Duplicate JSON key"):
        load_policy(path, now=NOW)


def test_expired_cli_policy_fails_before_network(tmp_path, monkeypatch, capsys) -> None:
    path = tmp_path / "policy.json"
    write_policy(
        path,
        {
            "schema_version": 1,
            "rules": {"content_security_policy": override(expires="2020-01-01")},
        },
    )
    monkeypatch.setattr(
        "tools.http_headers_audit.audit",
        lambda *args, **kwargs: pytest.fail("network must not be called"),
    )

    exit_code = audit_main(["https://example.com", "--policy", str(path)])

    assert exit_code == 2
    assert "expired" in capsys.readouterr().err


def test_offline_policy_validation_rule_listing_and_explanation(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "policy.json"
    write_policy(
        path,
        {"schema_version": 1, "rules": {"technology_disclosure": override()}},
    )

    assert policy_main(["validate", str(path)]) == 0
    assert "Policy valid: 1 rule overrides" in capsys.readouterr().out
    assert policy_main(["list-rules", "--json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert len(rules) == 24
    assert policy_main(["explain", "content_security_policy", "--json"]) == 0
    explanation = json.loads(capsys.readouterr().out)
    assert explanation["default_severity"] == "medium"
    assert policy_main(["explain", "unknown"]) == 2
    assert "Unknown rule" in capsys.readouterr().err


def test_shipped_policy_matches_shipped_batch_targets() -> None:
    root = Path(__file__).resolve().parent.parent
    policy = load_policy(root / "examples/policy.json", now=NOW)
    configured_urls = {spec.url for spec in load_targets(root / "examples/targets.json")}

    assert set(policy.targets) <= configured_urls


def test_policy_target_validation_uses_batch_urls(tmp_path, capsys) -> None:
    policy = tmp_path / "policy.json"
    targets = tmp_path / "targets.json"
    write_policy(
        policy,
        {
            "schema_version": 1,
            "targets": {"https://example.com": {"rules": {"technology_disclosure": override()}}},
        },
    )
    targets.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "targets": [{"name": "other", "url": "https://other.example"}],
            }
        ),
        encoding="utf-8",
    )

    assert policy_main(["validate", str(policy), "--targets", str(targets)]) == 2
    assert "do not match configured target URLs" in capsys.readouterr().err


def test_single_audit_json_records_policy_effect(demo_url, tmp_path, capsys) -> None:
    path = tmp_path / "policy.json"
    write_policy(
        path,
        {"schema_version": 1, "rules": {"content_security_policy": override()}},
    )

    exit_code = audit_main(
        [f"{demo_url}/insecure", "--allow-private", "--json", "--policy", str(path)]
    )
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert "content_security_policy" not in {item["rule"] for item in payload["findings"]}
    assert payload["policy"] == {"suppressed": 1, "severity_overrides": 0}


def test_batch_policy_applies_to_every_target(demo_url, tmp_path, capsys) -> None:
    policy = tmp_path / "policy.json"
    targets = tmp_path / "targets.json"
    write_policy(
        policy,
        {"schema_version": 1, "rules": {"technology_disclosure": override()}},
    )
    targets.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "targets": [
                    {"name": "secure", "url": f"{demo_url}/secure"},
                    {"name": "insecure", "url": f"{demo_url}/insecure"},
                ],
            }
        ),
        encoding="utf-8",
    )

    exit_code = batch_main([str(targets), "--allow-private", "--json", "--policy", str(policy)])
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert payload["summary"]["findings"] == 5
    assert payload["targets"][0]["findings"] == []
    assert payload["targets"][0]["policy"]["suppressed"] == 1
    assert payload["targets"][1]["policy"]["suppressed"] == 1
