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
    _primary_location_line_hash,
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


def test_document_matches_official_schema_and_github_fingerprint() -> None:
    result = make_result()
    comparison = BaselineComparison(
        created_at=datetime.now(UTC),
        new=(result.findings[0],),
        resolved=(),
        changed=(),
        unchanged=(result.findings[1],),
    )

    first = build_sarif(result, location="examples/nginx-headers.conf", comparison=comparison)
    second = build_sarif(result, location="examples/nginx-headers.conf", comparison=comparison)

    jsonschema.validate(first, SCHEMA)
    run = first["runs"][0]
    assert run["tool"]["driver"]["version"] == "1.4.0"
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
        "artifactLocation": {"uri": "examples/nginx-headers.conf"},
        "region": {"startLine": 1},
    }
    assert first == second
    for sarif_result in run["results"]:
        fingerprint = sarif_result["partialFingerprints"]["primaryLocationLineHash"]
        assert fingerprint == "48ed480d91e8742a:1"


def test_fingerprint_matches_utf16_and_line_ending_reference_vectors() -> None:
    source = "alpha\r\nbeta\t \ngamma😀\n"

    assert [_primary_location_line_hash(source, line) for line in (1, 2, 3)] == [
        "4518201865e4dd1b:1",
        "9b1f7bf19516376b:1",
        "dca18fafd6c4d391:1",
    ]


def test_missing_source_leaves_fingerprints_for_upload_action(tmp_path) -> None:
    document = build_sarif(make_result(), location="missing.conf", source_root=tmp_path)

    jsonschema.validate(document, SCHEMA)
    assert all("partialFingerprints" not in item for item in document["runs"][0]["results"])


def test_oversized_source_leaves_fingerprints_for_upload_action(tmp_path, monkeypatch) -> None:
    (tmp_path / "anchor.conf").write_text("ab", encoding="utf-8")
    monkeypatch.setattr("tools.sarif_report.MAX_FINGERPRINT_SOURCE_BYTES", 1)

    document = build_sarif(make_result(), location="anchor.conf", source_root=tmp_path)

    assert all("partialFingerprints" not in item for item in document["runs"][0]["results"])


def test_fingerprint_source_cannot_escape_repository_root(tmp_path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.conf"
    outside.write_text("secret = true\n", encoding="utf-8")
    (root / "anchor.conf").symlink_to(outside)

    document = build_sarif(make_result(), location="anchor.conf", source_root=root)

    assert all("partialFingerprints" not in item for item in document["runs"][0]["results"])


def test_fingerprint_source_symlink_loop_uses_upload_fallback(tmp_path) -> None:
    (tmp_path / "anchor.conf").symlink_to("anchor.conf")

    document = build_sarif(make_result(), location="anchor.conf", source_root=tmp_path)

    assert all("partialFingerprints" not in item for item in document["runs"][0]["results"])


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
