from __future__ import annotations

from datetime import UTC, datetime

import pytest

from tools.findings_baseline import BaselineComparison, Finding
from tools.http_headers_audit import AuditResult
from tools.summary_report import (
    MAX_SUMMARY_BYTES,
    SummaryError,
    render_batch_summary,
    render_summary,
    save_summary,
)


def make_result() -> AuditResult:
    return AuditResult(
        target="https://example.com/?q=one|two`code",
        final_url="https://example.com/<login>",
        status_code=200,
        findings=[
            Finding(
                "content_security_policy",
                "medium",
                "Missing <CSP>",
                "Header | absent\n![remote image](https://attacker.example/pixel.png)",
                "Add a restrictive policy",
            )
        ],
    )


def test_summary_escapes_untrusted_markdown_and_includes_baseline_counts(tmp_path) -> None:
    result = make_result()
    comparison = BaselineComparison(
        created_at=datetime.now(UTC),
        new=(result.findings[0],),
        resolved=(),
        changed=(),
        unchanged=(),
    )

    content = render_summary(result, comparison)
    output = tmp_path / "summary.md"
    save_summary(output, content)

    assert output.read_text(encoding="utf-8") == content
    assert "Missing &lt;CSP&gt;" in content
    assert "Header &#124; absent" in content
    assert "&#96;code" in content
    assert "![remote image]" not in content
    assert "&#33;&#91;remote image&#93;" in content
    assert "&#40;https://attacker.example/pixel.png&#41;" in content
    assert "| 1 | 0 | 0 | 0 |" in content
    assert "Passive response-header review only" in content


def test_empty_summary_is_explicit() -> None:
    result = make_result()
    result.findings = []

    assert "No findings from this baseline." in render_summary(result)


def test_policy_effects_are_visible_in_single_and_batch_summaries() -> None:
    result = make_result()
    result.policy = {"suppressed": 2, "severity_overrides": 1}

    assert "`2` suppressed, `1` severity overrides" in render_summary(result)

    payload = {
        "summary": {
            "total": 1,
            "completed": 1,
            "failed": 0,
            "findings": 1,
            "new": 0,
            "resolved": 0,
        },
        "targets": [
            {
                "name": "policy-demo",
                "target": result.target,
                "status": "completed",
                "final_url": result.final_url,
                "status_code": result.status_code,
                "findings": [],
                "policy": result.policy,
            }
        ],
    }
    assert "`2` suppressed, `1` severity overrides" in render_batch_summary(payload)


def test_summary_rejects_symlink_and_missing_directory(tmp_path) -> None:
    target = tmp_path / "target.md"
    target.write_text("previous", encoding="utf-8")
    link = tmp_path / "summary.md"
    link.symlink_to(target)

    with pytest.raises(SummaryError, match="symbolic-link"):
        save_summary(link, "replacement")
    with pytest.raises(SummaryError, match="directory does not exist"):
        save_summary(tmp_path / "missing" / "summary.md", "content")

    assert target.read_text(encoding="utf-8") == "previous"


def test_summary_size_limit_does_not_replace_existing_file(tmp_path, monkeypatch) -> None:
    output = tmp_path / "summary.md"
    output.write_text("previous", encoding="utf-8")
    monkeypatch.setattr("tools.summary_report.MAX_SUMMARY_BYTES", 4)

    with pytest.raises(SummaryError, match="exceeds"):
        save_summary(output, "replacement")

    assert output.read_text(encoding="utf-8") == "previous"
    assert MAX_SUMMARY_BYTES > 4


def test_batch_summary_covers_completed_and_failed_targets() -> None:
    payload = {
        "summary": {
            "total": 2,
            "completed": 1,
            "failed": 1,
            "findings": 0,
            "new": 0,
            "resolved": 0,
        },
        "targets": [
            {
                "name": "secure",
                "target": "https://secure.example",
                "status": "completed",
                "final_url": "https://secure.example",
                "status_code": 200,
                "findings": [],
            },
            {
                "name": "broken",
                "target": "https://broken.example",
                "status": "error",
                "error": "Connection <failed>",
            },
        ],
    }

    content = render_batch_summary(payload)

    assert "| 2 | 1 | 1 | 0 | 0 | 0 |" in content
    assert "No findings from this baseline." in content
    assert "Connection &lt;failed&gt;" in content


def test_batch_summary_rejects_malformed_payload() -> None:
    with pytest.raises(SummaryError, match="summary is missing"):
        render_batch_summary({"summary": []})
    valid_counts = {
        field: 0 for field in ("total", "completed", "failed", "findings", "new", "resolved")
    }
    with pytest.raises(SummaryError, match="targets are missing"):
        render_batch_summary({"summary": valid_counts, "targets": None})
