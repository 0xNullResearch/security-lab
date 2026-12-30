"""Versioned, target-bound baselines and deterministic finding diffs."""

from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from .http_headers_audit import AuditResult

Severity = Literal["high", "medium", "low", "info"]
SEVERITY_ORDER: dict[str, int] = {"high": 3, "medium": 2, "low": 1, "info": 0}
BASELINE_SCHEMA_VERSION = 1
MAX_BASELINE_BYTES = 1024 * 1024
DEFAULT_BASELINE_MAX_AGE_DAYS = 30
MAX_BASELINE_AGE_DAYS = 365


class BaselineError(ValueError):
    """A baseline validation or file operation error safe to show to the user."""


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    title: str
    evidence: str
    remediation: str


@dataclass(frozen=True)
class ChangedFinding:
    before: Finding
    after: Finding

    def to_dict(self) -> dict[str, object]:
        return {"before": asdict(self.before), "after": asdict(self.after)}


@dataclass(frozen=True)
class Baseline:
    target: str
    created_at: datetime
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class BaselineComparison:
    created_at: datetime
    new: tuple[Finding, ...]
    resolved: tuple[Finding, ...]
    changed: tuple[ChangedFinding, ...]
    unchanged: tuple[Finding, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "created_at": format_timestamp(self.created_at),
            "summary": {
                "new": len(self.new),
                "resolved": len(self.resolved),
                "changed": len(self.changed),
                "unchanged": len(self.unchanged),
            },
            "new": [asdict(finding) for finding in self.new],
            "resolved": [asdict(finding) for finding in self.resolved],
            "changed": [change.to_dict() for change in self.changed],
            "unchanged": [asdict(finding) for finding in self.unchanged],
        }


def format_timestamp(value: datetime) -> str:
    """Serialize an aware datetime in a stable UTC format."""
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _finding_sort_key(finding: Finding) -> tuple[int, str, str, str, str]:
    return (
        -SEVERITY_ORDER[finding.severity],
        finding.rule,
        finding.title,
        finding.evidence,
        finding.remediation,
    )


def _finding_from_json(value: object) -> Finding:
    if not isinstance(value, dict):
        raise BaselineError("Every baseline finding must be a JSON object")
    fields = ("rule", "severity", "title", "evidence", "remediation")
    if any(not isinstance(value.get(field), str) for field in fields):
        raise BaselineError("Every baseline finding must contain five string fields")
    severity = value["severity"]
    if severity not in SEVERITY_ORDER:
        raise BaselineError(f"Unsupported baseline finding severity: {severity}")
    return Finding(
        rule=value["rule"],
        severity=severity,
        title=value["title"],
        evidence=value["evidence"],
        remediation=value["remediation"],
    )


def _parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise BaselineError("Baseline created_at must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BaselineError("Baseline created_at is not a valid ISO 8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise BaselineError("Baseline created_at must include a timezone")
    return parsed.astimezone(UTC)


def load_baseline(
    path: str | Path,
    *,
    expected_target: str,
    max_age_days: int = DEFAULT_BASELINE_MAX_AGE_DAYS,
    now: datetime | None = None,
) -> Baseline:
    """Load a bounded JSON baseline and enforce target and freshness boundaries."""
    if not 1 <= max_age_days <= MAX_BASELINE_AGE_DAYS:
        raise BaselineError(f"Baseline max age must be between 1 and {MAX_BASELINE_AGE_DAYS} days")
    baseline_path = Path(path)
    if baseline_path.is_symlink():
        raise BaselineError("Symbolic-link baselines are not accepted")
    try:
        file_stat = baseline_path.stat()
        if not stat.S_ISREG(file_stat.st_mode):
            raise BaselineError("Baseline path is not a regular file")
        if file_stat.st_size > MAX_BASELINE_BYTES:
            raise BaselineError(f"Baseline exceeds the {MAX_BASELINE_BYTES}-byte limit")
        payload = json.loads(baseline_path.read_text(encoding="utf-8"))
    except BaselineError:
        raise
    except FileNotFoundError as exc:
        raise BaselineError(f"Baseline not found: {baseline_path}") from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"Cannot read baseline: {baseline_path}") from exc

    if not isinstance(payload, dict) or payload.get("schema_version") != BASELINE_SCHEMA_VERSION:
        raise BaselineError(f"Baseline schema_version must be {BASELINE_SCHEMA_VERSION}")
    if payload.get("target") != expected_target:
        raise BaselineError("Baseline target does not match the audited URL")
    raw_findings = payload.get("findings")
    if not isinstance(raw_findings, list):
        raise BaselineError("Baseline findings must be a JSON array")
    findings = tuple(_finding_from_json(item) for item in raw_findings)
    created_at = _parse_timestamp(payload.get("created_at"))
    current_time = (now or datetime.now(UTC)).astimezone(UTC)
    if created_at > current_time + timedelta(minutes=5):
        raise BaselineError("Baseline created_at is in the future")
    if current_time - created_at > timedelta(days=max_age_days):
        raise BaselineError(f"Baseline is older than the allowed {max_age_days} days")
    return Baseline(expected_target, created_at, findings)


def save_baseline(path: str | Path, result: AuditResult) -> None:
    """Atomically save the current result without following an existing symlink."""
    baseline_path = Path(path)
    if baseline_path.is_symlink():
        raise BaselineError("Refusing to replace a symbolic-link baseline")
    if not baseline_path.parent.is_dir():
        raise BaselineError(f"Baseline directory does not exist: {baseline_path.parent}")
    payload = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "created_at": format_timestamp(datetime.now(UTC)),
        **result.to_dict(),
    }
    serialized = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    if len(serialized) > MAX_BASELINE_BYTES:
        raise BaselineError(f"Baseline output exceeds the {MAX_BASELINE_BYTES}-byte limit")
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=baseline_path.parent,
            prefix=f".{baseline_path.name}.",
            delete=False,
        ) as temporary:
            temporary_name = temporary.name
            temporary.write(serialized)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, baseline_path)
    except OSError as exc:
        if temporary_name:
            with contextlib.suppress(OSError):
                Path(temporary_name).unlink(missing_ok=True)
        raise BaselineError(f"Cannot save baseline: {baseline_path}") from exc


def compare_findings(baseline: Baseline, current: list[Finding]) -> BaselineComparison:
    """Compare finding groups while preserving duplicates and reporting changed evidence."""
    before_groups: dict[tuple[str, str], list[Finding]] = {}
    after_groups: dict[tuple[str, str], list[Finding]] = {}
    for finding in baseline.findings:
        before_groups.setdefault((finding.rule, finding.title), []).append(finding)
    for finding in current:
        after_groups.setdefault((finding.rule, finding.title), []).append(finding)

    new: list[Finding] = []
    resolved: list[Finding] = []
    changed: list[ChangedFinding] = []
    unchanged: list[Finding] = []
    for key in sorted(set(before_groups) | set(after_groups)):
        before = sorted(before_groups.get(key, []), key=_finding_sort_key)
        after = sorted(after_groups.get(key, []), key=_finding_sort_key)
        before_counts = Counter(before)
        after_counts = Counter(after)
        unchanged.extend((before_counts & after_counts).elements())
        remaining_before = list((before_counts - after_counts).elements())
        remaining_after = list((after_counts - before_counts).elements())
        paired_count = min(len(remaining_before), len(remaining_after))
        for index in range(paired_count):
            changed.append(ChangedFinding(remaining_before[index], remaining_after[index]))
        resolved.extend(remaining_before[paired_count:])
        new.extend(remaining_after[paired_count:])

    return BaselineComparison(
        created_at=baseline.created_at,
        new=tuple(sorted(new, key=_finding_sort_key)),
        resolved=tuple(sorted(resolved, key=_finding_sort_key)),
        changed=tuple(
            sorted(
                changed, key=lambda item: (item.after.rule, item.after.title, item.after.evidence)
            )
        ),
        unchanged=tuple(sorted(unchanged, key=_finding_sort_key)),
    )
