from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime, timedelta

import pytest

from tools.findings_baseline import (
    MAX_BASELINE_BYTES,
    Baseline,
    BaselineError,
    Finding,
    compare_findings,
    load_baseline,
    save_baseline,
)
from tools.http_headers_audit import AuditResult

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)


def make_finding(
    rule: str = "content_security_policy",
    severity: str = "medium",
    title: str = "Missing Content-Security-Policy",
    evidence: str = "The header is absent",
) -> Finding:
    return Finding(rule, severity, title, evidence, "Add the security control")


def make_result(target: str = "https://example.com") -> AuditResult:
    return AuditResult(target, target, 200, [make_finding()])


def write_baseline(path, *, created_at: datetime, target: str = "https://example.com") -> None:
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "created_at": created_at.isoformat().replace("+00:00", "Z"),
                "target": target,
                "final_url": target,
                "status_code": 200,
                "findings": [],
            }
        ),
        encoding="utf-8",
    )


def test_baseline_round_trip_is_target_bound_and_private(tmp_path) -> None:
    path = tmp_path / "baseline.json"
    result = make_result()

    save_baseline(path, result)
    loaded = load_baseline(path, expected_target=result.target)

    assert loaded.target == result.target
    assert loaded.findings == tuple(result.findings)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text(encoding="utf-8"))["schema_version"] == 1


def test_baseline_rejects_a_different_target(tmp_path) -> None:
    path = tmp_path / "baseline.json"
    save_baseline(path, make_result())

    with pytest.raises(BaselineError, match="target does not match"):
        load_baseline(path, expected_target="https://other.example", now=NOW)


def test_baseline_rejects_expired_and_future_timestamps(tmp_path) -> None:
    expired = tmp_path / "expired.json"
    future = tmp_path / "future.json"
    write_baseline(expired, created_at=NOW - timedelta(days=31))
    write_baseline(future, created_at=NOW + timedelta(minutes=6))

    with pytest.raises(BaselineError, match="older than"):
        load_baseline(expired, expected_target="https://example.com", now=NOW)
    with pytest.raises(BaselineError, match="future"):
        load_baseline(future, expected_target="https://example.com", now=NOW)


def test_baseline_rejects_naive_timestamp_and_invalid_age(tmp_path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "created_at": "2026-12-30T12:00:00",
                "target": "https://example.com",
                "findings": [],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(BaselineError, match="timezone"):
        load_baseline(path, expected_target="https://example.com", now=NOW)
    with pytest.raises(BaselineError, match="between 1 and 365"):
        load_baseline(path, expected_target="https://example.com", max_age_days=0)


def test_baseline_rejects_symlinks_for_read_and_write(tmp_path) -> None:
    target = tmp_path / "target.json"
    link = tmp_path / "baseline.json"
    save_baseline(target, make_result())
    os.symlink(target.name, link)

    with pytest.raises(BaselineError, match="Symbolic-link"):
        load_baseline(link, expected_target="https://example.com", now=NOW)
    with pytest.raises(BaselineError, match="symbolic-link"):
        save_baseline(link, make_result())


def test_baseline_rejects_oversized_and_malformed_documents(tmp_path) -> None:
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b" " * (MAX_BASELINE_BYTES + 1))
    malformed = tmp_path / "malformed.json"
    malformed.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "created_at": "2026-12-30T12:00:00Z",
                "target": "https://example.com",
                "findings": [{"rule": "missing-fields"}],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(BaselineError, match="byte limit"):
        load_baseline(oversized, expected_target="https://example.com", now=NOW)
    with pytest.raises(BaselineError, match="five string fields"):
        load_baseline(malformed, expected_target="https://example.com", now=NOW)


def test_comparison_reports_new_resolved_changed_and_unchanged() -> None:
    unchanged = make_finding("same", "low", "Same", "unchanged")
    before_changed = make_finding("changed", "medium", "Changed", "old evidence")
    after_changed = make_finding("changed", "high", "Changed", "new evidence")
    baseline = Baseline(
        "https://example.com",
        NOW,
        (unchanged, make_finding("resolved", "high", "Resolved"), before_changed),
    )

    comparison = compare_findings(
        baseline,
        [unchanged, make_finding("new", "medium", "New"), after_changed],
    )

    assert comparison.new == (make_finding("new", "medium", "New"),)
    assert comparison.resolved == (make_finding("resolved", "high", "Resolved"),)
    assert comparison.unchanged == (unchanged,)
    assert len(comparison.changed) == 1
    assert comparison.changed[0].before == before_changed
    assert comparison.changed[0].after == after_changed
    assert comparison.to_dict()["summary"] == {
        "new": 1,
        "resolved": 1,
        "changed": 1,
        "unchanged": 1,
    }


def test_comparison_preserves_duplicate_findings() -> None:
    duplicate = make_finding("cookie_secure", "medium", "Cookie session lacks Secure")
    baseline = Baseline("https://example.com", NOW, (duplicate, duplicate))

    comparison = compare_findings(baseline, [duplicate])

    assert comparison.unchanged == (duplicate,)
    assert comparison.resolved == (duplicate,)
    assert not comparison.new
    assert not comparison.changed


def test_save_baseline_requires_an_existing_directory(tmp_path) -> None:
    with pytest.raises(BaselineError, match="directory does not exist"):
        save_baseline(tmp_path / "missing" / "baseline.json", make_result())


def test_oversized_output_does_not_replace_a_usable_baseline(tmp_path) -> None:
    path = tmp_path / "baseline.json"
    save_baseline(path, make_result())
    previous_contents = path.read_bytes()
    oversized_result = make_result()
    oversized_result.findings = [
        make_finding(evidence="x" * MAX_BASELINE_BYTES),
    ]

    with pytest.raises(BaselineError, match="output exceeds"):
        save_baseline(path, oversized_result)

    assert path.read_bytes() == previous_contents
    assert load_baseline(path, expected_target=oversized_result.target).findings == (
        make_finding(),
    )
