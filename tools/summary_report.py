"""Safe Markdown summaries for terminals, GitHub Actions, and release evidence."""

from __future__ import annotations

import contextlib
import html
import os
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .findings_baseline import BaselineComparison, Finding
    from .http_headers_audit import AuditResult

MAX_SUMMARY_BYTES = 256 * 1024


class SummaryError(ValueError):
    """A summary validation or file operation error safe to show to the user."""


def _text(value: object, *, limit: int = 240) -> str:
    compact = " ".join(str(value).splitlines())
    if len(compact) > limit:
        compact = f"{compact[: limit - 1]}…"
    escaped = html.escape(compact, quote=False)
    return escaped.translate(
        str.maketrans(
            {
                "|": "&#124;",
                "`": "&#96;",
                "!": "&#33;",
                "[": "&#91;",
                "]": "&#93;",
                "(": "&#40;",
                ")": "&#41;",
            }
        )
    )


def _finding_rows(
    findings: list[Finding] | tuple[Finding, ...], state: str = "current"
) -> list[str]:
    return [
        f"| {_text(state)} | {_text(item.severity)} | `{_text(item.rule)}` "
        f"| {_text(item.title)} | {_text(item.evidence)} | {_text(item.remediation)} |"
        for item in findings
    ]


def render_summary(
    result: AuditResult,
    comparison: BaselineComparison | None = None,
    *,
    heading: str = "HTTP security-header audit",
) -> str:
    """Render one report without raw HTML, response bodies, or external assets."""
    lines = [
        f"## {_text(heading)}",
        "",
        f"- **Target:** `{_text(result.target)}`",
        f"- **Final URL:** `{_text(result.final_url)}`",
        f"- **HTTP status:** `{result.status_code}`",
        f"- **Findings:** `{len(result.findings)}`",
    ]
    if result.policy is not None:
        lines.append(
            f"- **Policy:** `{result.policy['suppressed']}` suppressed, "
            f"`{result.policy['severity_overrides']}` severity overrides"
        )
    lines.extend(
        [
            "",
            "> Passive response-header review only. No vulnerability is proven or excluded.",
            "",
        ]
    )
    if comparison is not None:
        lines.extend(
            [
                "### Baseline diff",
                "",
                "| New | Resolved | Changed | Unchanged |",
                "| ---: | ---: | ---: | ---: |",
                f"| {len(comparison.new)} | {len(comparison.resolved)} "
                f"| {len(comparison.changed)} | {len(comparison.unchanged)} |",
                "",
            ]
        )
    if result.findings or comparison is not None:
        lines.extend(
            [
                "| State | Severity | Rule | Finding | Evidence | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
                *_finding_rows(result.findings),
            ]
        )
        if comparison is not None:
            lines.extend(_finding_rows(comparison.new, "new"))
            lines.extend(_finding_rows(comparison.resolved, "resolved"))
            lines.extend(
                _finding_rows(tuple(change.after for change in comparison.changed), "changed")
            )
    else:
        lines.append("No findings from this baseline.")
    return "\n".join(lines).rstrip() + "\n"


def render_batch_summary(payload: dict[str, object]) -> str:
    """Render an aggregate batch payload produced by ``batch_audit``."""
    summary = payload.get("summary")
    required_counts = ("total", "completed", "failed", "findings", "new", "resolved")
    if not isinstance(summary, dict) or any(
        not isinstance(summary.get(field), int) for field in required_counts
    ):
        raise SummaryError("Batch summary is missing")
    lines = [
        "## HTTP security-header batch audit",
        "",
        "| Targets | Completed | Operational errors | Findings | New | Resolved |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {summary['total']} | {summary['completed']} | {summary['failed']} "
        f"| {summary['findings']} | {summary['new']} | {summary['resolved']} |",
        "",
        "> Passive response-header review only. No vulnerability is proven or excluded.",
        "",
    ]
    targets = payload.get("targets")
    if not isinstance(targets, list):
        raise SummaryError("Batch targets are missing")
    for target in targets:
        if not isinstance(target, dict):
            continue
        lines.extend(
            [
                f"### {_text(target.get('name', 'target'))}",
                "",
                f"- **Target:** `{_text(target.get('target', ''))}`",
                f"- **State:** `{_text(target.get('status', 'unknown'))}`",
            ]
        )
        if target.get("status") == "error":
            lines.extend([f"- **Error:** {_text(target.get('error', 'unknown error'))}", ""])
            continue
        lines.extend(
            [
                f"- **Final URL:** `{_text(target.get('final_url', ''))}`",
                f"- **HTTP status:** `{_text(target.get('status_code', ''))}`",
            ]
        )
        policy = target.get("policy")
        if isinstance(policy, dict):
            lines.append(
                f"- **Policy:** `{_text(policy.get('suppressed', 0))}` suppressed, "
                f"`{_text(policy.get('severity_overrides', 0))}` severity overrides"
            )
        lines.append("")
        findings = target.get("findings", [])
        if isinstance(findings, list) and findings:
            lines.extend(
                [
                    "| Severity | Rule | Finding | Evidence | Remediation |",
                    "| :--- | :--- | :--- | :--- | :--- |",
                ]
            )
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                lines.append(
                    f"| {_text(finding.get('severity', ''))} | `{_text(finding.get('rule', ''))}` "
                    f"| {_text(finding.get('title', ''))} | {_text(finding.get('evidence', ''))} "
                    f"| {_text(finding.get('remediation', ''))} |"
                )
            lines.append("")
        else:
            lines.extend(["No findings from this baseline.", ""])
    return "\n".join(lines).rstrip() + "\n"


def save_summary(path: str | Path, content: str) -> None:
    """Write a bounded UTF-8 summary atomically without replacing a symlink."""
    summary_path = Path(path)
    if summary_path.is_symlink():
        raise SummaryError("Refusing to replace a symbolic-link summary")
    if not summary_path.parent.is_dir():
        raise SummaryError(f"Summary directory does not exist: {summary_path.parent}")
    serialized = content.encode("utf-8")
    if len(serialized) > MAX_SUMMARY_BYTES:
        raise SummaryError(f"Summary exceeds the {MAX_SUMMARY_BYTES}-byte limit")
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=summary_path.parent,
            prefix=f".{summary_path.name}.",
            delete=False,
        ) as temporary:
            temporary_name = temporary.name
            temporary.write(serialized)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, summary_path)
    except OSError as exc:
        if temporary_name:
            with contextlib.suppress(OSError):
                Path(temporary_name).unlink(missing_ok=True)
        raise SummaryError(f"Cannot save summary: {summary_path}") from exc
