from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest

from tools.findings_baseline import BaselineComparison, Finding
from tools.http_headers_audit import AuditResult
from tools.sarif_report import (
    SarifError,
    build_sarif,
    normalize_location,
    save_sarif,
)

SCHEMA = json.loads(
    (Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)


def make_result() -> AuditResult:
    return AuditResult(
        target="https://example.com/login",
        final_url="https://example.com/login",
        status_code=200,
        findings=[
            Finding(
                "content_security_policy",
                "medium",
                "Missing Content-Security-Policy",
                "The Content-Security-Policy header is absent",
                "Define a restrictive CSP",
            ),
            Finding(
                "cookie_httponly",
                "low",
                "Cookie session lacks HttpOnly",
                "The HttpOnly attribute is absent",
                "Set HttpOnly unless JavaScript strictly requires access",
            ),
        ],
    )


def test_document_matches_official_schema_and_contains_stable_metadata() -> None:
    result = make_result()
    comparison = BaselineComparison(
        created_at=datetime.now(UTC),
        new=(result.findings[0],),
        resolved=(),
        changed=(),
        unchanged=(result.findings[1],),
    )

    first = build_sarif(result, location="deploy/nginx.conf", comparison=comparison)
    second = build_sarif(result, location="deploy/nginx.conf", comparison=comparison)

    jsonschema.validate(first, SCHEMA)
    run = first["runs"][0]
    assert run["tool"]["driver"]["version"] == "1.2.0"
    assert run["properties"]["baseline"] == {
        "new": 1,
        "resolved": 0,
        "changed": 0,
        "unchanged": 1,
    }
    assert len(run["results"]) == 2
    assert run["results"][0]["level"] == "warning"
    assert run["results"][0]["ruleIndex"] == 0
    assert run["results"][0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "deploy/nginx.conf"},
        "region": {"startLine": 1},
    }
    assert first == second
    for sarif_result in run["results"]:
        fingerprint = sarif_result["partialFingerprints"]["primaryLocationLineHash"]
        assert len(fingerprint) == 66
        assert fingerprint.endswith(":1")


def test_empty_findings_still_produce_a_valid_run() -> None:
    result = make_result()
    result.findings = []

    document = build_sarif(result, location="README.md")

    jsonschema.validate(document, SCHEMA)
    assert document["runs"][0]["tool"]["driver"]["rules"] == []
    assert document["runs"][0]["results"] == []


@pytest.mark.parametrize(
    "location",
    ["", "/etc/passwd", "../secrets", "deploy\\nginx.conf", "https://example.com/report"],
)
def test_unsafe_or_non_repository_locations_are_rejected(location: str) -> None:
    with pytest.raises(SarifError):
        normalize_location(location)


def test_location_is_normalized_as_a_uri() -> None:
    assert normalize_location("deploy/my headers.conf") == "deploy/my%20headers.conf"


def test_symlink_output_is_rejected_without_touching_the_target(tmp_path) -> None:
    target = tmp_path / "existing.sarif"
    target.write_text("previous report", encoding="utf-8")
    output = tmp_path / "report.sarif"
    output.symlink_to(target)

    with pytest.raises(SarifError, match="symbolic-link"):
        save_sarif(output, make_result(), location="README.md")

    assert target.read_text(encoding="utf-8") == "previous report"


def test_oversized_output_does_not_replace_an_existing_report(tmp_path, monkeypatch) -> None:
    output = tmp_path / "report.sarif"
    output.write_text("previous report", encoding="utf-8")
    monkeypatch.setattr("tools.sarif_report.MAX_SARIF_BYTES", 100)

    with pytest.raises(SarifError, match="output exceeds"):
        save_sarif(output, make_result(), location="README.md")

    assert output.read_text(encoding="utf-8") == "previous report"
