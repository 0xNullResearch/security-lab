#!/usr/bin/env python3
"""Audit a bounded set of authorized HTTP targets with independent reports."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

if __package__:
    from .findings_baseline import (
        DEFAULT_BASELINE_MAX_AGE_DAYS,
        MAX_BASELINE_AGE_DAYS,
        BaselineComparison,
        BaselineError,
        compare_findings,
        load_baseline,
        save_baseline,
    )
    from .http_headers_audit import SEVERITY_ORDER, AuditError, AuditResult, audit
    from .policy import Policy, PolicyError, apply_policy, load_policy
    from .sarif_report import SarifError, save_sarif
    from .summary_report import SummaryError, render_batch_summary, save_summary
else:
    from findings_baseline import (
        DEFAULT_BASELINE_MAX_AGE_DAYS,
        MAX_BASELINE_AGE_DAYS,
        BaselineComparison,
        BaselineError,
        compare_findings,
        load_baseline,
        save_baseline,
    )
    from http_headers_audit import SEVERITY_ORDER, AuditError, AuditResult, audit
    from policy import Policy, PolicyError, apply_policy, load_policy
    from sarif_report import SarifError, save_sarif
    from summary_report import SummaryError, render_batch_summary, save_summary

MAX_CONFIG_BYTES = 1024 * 1024
MAX_TARGETS = 64
MAX_JOBS = 8
TARGET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
BATCH_SCHEMA_VERSION = 1


class BatchError(ValueError):
    """A batch configuration or file operation error safe to show to the user."""


@dataclass(frozen=True)
class TargetSpec:
    name: str
    url: str
    timeout: float = 10.0
    location: str = "README.md"
    baseline: Path | None = None
    save_baseline: Path | None = None


@dataclass
class TargetReport:
    spec: TargetSpec
    result: AuditResult | None = None
    comparison: BaselineComparison | None = None
    sarif_file: Path | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        if self.error is not None:
            return {
                "name": self.spec.name,
                "target": self.spec.url,
                "status": "error",
                "error": self.error,
            }
        if self.result is None:
            raise BatchError(f"Target {self.spec.name} has neither a result nor an error")
        payload: dict[str, object] = {
            "name": self.spec.name,
            "status": "completed",
            **self.result.to_dict(),
        }
        if self.comparison is not None:
            payload["baseline"] = self.comparison.to_dict()
        if self.sarif_file is not None:
            payload["sarif_file"] = str(self.sarif_file)
        return payload


def _config_path(value: object, parent: Path, field: str) -> Path:
    if not isinstance(value, str) or not value or len(value) > 500 or "\x00" in value:
        raise BatchError(f"Target {field} must be a non-empty path of at most 500 characters")
    path = Path(value)
    return path if path.is_absolute() else parent / path


def _path_identity(path: Path) -> str:
    try:
        return os.path.normcase(str(path.resolve(strict=False)))
    except (OSError, RuntimeError) as exc:
        raise BatchError(f"Cannot resolve baseline path: {path}") from exc


def load_targets(path: str | Path) -> list[TargetSpec]:
    """Load and strictly validate a bounded schema-v1 targets document."""
    config_path = Path(path)
    if config_path.is_symlink():
        raise BatchError("Symbolic-link target configuration is not accepted")
    try:
        file_stat = config_path.stat()
        if not stat.S_ISREG(file_stat.st_mode):
            raise BatchError("Target configuration is not a regular file")
        if file_stat.st_size > MAX_CONFIG_BYTES:
            raise BatchError(f"Target configuration exceeds {MAX_CONFIG_BYTES} bytes")
        payload = json.loads(config_path.read_text(encoding="utf-8"))
    except BatchError:
        raise
    except FileNotFoundError as exc:
        raise BatchError(f"Target configuration not found: {config_path}") from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BatchError(f"Cannot read target configuration: {config_path}") from exc

    if not isinstance(payload, dict) or set(payload) != {"schema_version", "targets"}:
        raise BatchError("Configuration must contain only schema_version and targets")
    if payload.get("schema_version") != BATCH_SCHEMA_VERSION:
        raise BatchError(f"Configuration schema_version must be {BATCH_SCHEMA_VERSION}")
    raw_targets = payload.get("targets")
    if not isinstance(raw_targets, list) or not 1 <= len(raw_targets) <= MAX_TARGETS:
        raise BatchError(f"Configuration must contain 1-{MAX_TARGETS} targets")

    targets: list[TargetSpec] = []
    names: set[str] = set()
    allowed_fields = {"name", "url", "timeout", "location", "baseline", "save_baseline"}
    for index, raw_target in enumerate(raw_targets, start=1):
        if not isinstance(raw_target, dict) or not set(raw_target) <= allowed_fields:
            raise BatchError(f"Target {index} contains unsupported fields")
        if not {"name", "url"} <= set(raw_target):
            raise BatchError(f"Target {index} requires name and url")
        name = raw_target["name"]
        url = raw_target["url"]
        if not isinstance(name, str) or not TARGET_NAME.fullmatch(name):
            raise BatchError(f"Target {index} has an invalid name")
        if name.casefold() in names:
            raise BatchError(f"Duplicate target name: {name}")
        if not isinstance(url, str) or not url or len(url) > 2048 or "\x00" in url:
            raise BatchError(f"Target {name} has an invalid URL")
        timeout = raw_target.get("timeout", 10.0)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise BatchError(f"Target {name} timeout must be numeric")
        if not 0 < timeout <= 60:
            raise BatchError(f"Target {name} timeout must be greater than 0 and at most 60")
        location = raw_target.get("location", "README.md")
        if not isinstance(location, str):
            raise BatchError(f"Target {name} location must be a string")
        baseline = (
            _config_path(raw_target["baseline"], config_path.parent, "baseline")
            if "baseline" in raw_target
            else None
        )
        save_baseline_path = (
            _config_path(raw_target["save_baseline"], config_path.parent, "save_baseline")
            if "save_baseline" in raw_target
            else None
        )
        targets.append(
            TargetSpec(
                name=name,
                url=url,
                timeout=float(timeout),
                location=location,
                baseline=baseline,
                save_baseline=save_baseline_path,
            )
        )
        names.add(name.casefold())

    write_paths: dict[str, str] = {}
    for target in targets:
        if target.save_baseline is None:
            continue
        identity = _path_identity(target.save_baseline)
        if identity in write_paths:
            raise BatchError(
                f"Targets {write_paths[identity]} and {target.name} share a baseline output"
            )
        conflicting_reader = next(
            (
                other.name
                for other in targets
                if other.name != target.name
                and other.baseline is not None
                and _path_identity(other.baseline) == identity
            ),
            None,
        )
        if conflicting_reader is not None:
            raise BatchError(
                f"Target {target.name} writes the baseline read by {conflicting_reader}"
            )
        write_paths[identity] = target.name
    return targets


def run_target(
    spec: TargetSpec,
    *,
    allow_private: bool,
    baseline_max_age: int,
    sarif_directory: Path | None,
    source_root: Path,
    policy: Policy | None,
) -> TargetReport:
    """Run one isolated target and retain a sanitized operational error on failure."""
    report = TargetReport(spec)
    try:
        baseline = (
            load_baseline(
                spec.baseline,
                expected_target=spec.url,
                max_age_days=baseline_max_age,
            )
            if spec.baseline is not None
            else None
        )
        report.result = audit(spec.url, timeout=spec.timeout, allow_private=allow_private)
        if policy is not None:
            report.result = apply_policy(report.result, policy)
        report.comparison = (
            compare_findings(baseline, report.result.findings) if baseline is not None else None
        )
        if sarif_directory is not None:
            report.sarif_file = sarif_directory / f"{spec.name}.sarif"
            save_sarif(
                report.sarif_file,
                report.result,
                location=spec.location,
                comparison=report.comparison,
                source_root=source_root,
            )
        if spec.save_baseline is not None:
            save_baseline(spec.save_baseline, report.result)
    except (AuditError, BaselineError, SarifError) as exc:
        report.error = str(exc)
        report.result = None
        report.comparison = None
        report.sarif_file = None
    return report


def build_payload(reports: list[TargetReport]) -> dict[str, object]:
    """Build a deterministic aggregate JSON document in configuration order."""
    targets = [report.to_dict() for report in reports]
    completed = [report for report in reports if report.result is not None]
    return {
        "schema_version": BATCH_SCHEMA_VERSION,
        "summary": {
            "total": len(reports),
            "completed": len(completed),
            "failed": len(reports) - len(completed),
            "findings": sum(len(report.result.findings) for report in completed),
            "new": sum(
                len(report.comparison.new) for report in completed if report.comparison is not None
            ),
            "resolved": sum(
                len(report.comparison.resolved)
                for report in completed
                if report.comparison is not None
            ),
        },
        "targets": targets,
    }


def render_text(payload: dict[str, object]) -> str:
    summary = payload["summary"]
    lines = [
        "Batch summary: "
        f"{summary['completed']}/{summary['total']} completed, "
        f"{summary['failed']} operational errors, {summary['findings']} findings, "
        f"{summary['new']} new, {summary['resolved']} resolved"
    ]
    for target in payload["targets"]:
        if target["status"] == "error":
            lines.append(f"[ERROR] {target['name']}: {target['error']}")
            continue
        lines.append(
            f"[DONE] {target['name']}: HTTP {target['status_code']}, "
            f"{len(target['findings'])} findings, final URL {target['final_url']}"
        )
        policy = target.get("policy")
        if policy is not None:
            lines.append(
                f"  Policy: {policy['suppressed']} suppressed, "
                f"{policy['severity_overrides']} severity overrides"
            )
        baseline = target.get("baseline")
        if baseline is not None:
            lines.append(
                "  Baseline: "
                f"{baseline['summary']['new']} new, "
                f"{baseline['summary']['resolved']} resolved, "
                f"{baseline['summary']['changed']} changed"
            )
    lines.append(
        "Scope: passive response-header review only; no vulnerability is proven or excluded."
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets_file", help="Schema-v1 JSON target configuration")
    parser.add_argument("--jobs", type=int, default=2, help=f"Concurrent targets (1-{MAX_JOBS})")
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/loopback addresses for every target in your own lab",
    )
    parser.add_argument("--json", action="store_true", help="Emit aggregate JSON")
    parser.add_argument(
        "--sarif-directory",
        type=Path,
        help="Existing directory for one independently named SARIF report per target",
    )
    parser.add_argument("--summary", type=Path, help="Atomically write aggregate Markdown")
    parser.add_argument("--policy", help="Load a schema-v1 expiring rule policy")
    parser.add_argument("--source-root", type=Path, default=Path.cwd())
    parser.add_argument("--fail-on", choices=("never", "high", "medium", "low"), default="never")
    parser.add_argument(
        "--baseline-max-age",
        type=int,
        default=DEFAULT_BASELINE_MAX_AGE_DAYS,
        metavar="DAYS",
        help=f"Maximum accepted baseline age (1-{MAX_BASELINE_AGE_DAYS}; default 30)",
    )
    parser.add_argument(
        "--fail-on-new",
        choices=("never", "high", "medium", "low"),
        default="never",
        help="Require every target baseline and fail when a new finding reaches this severity",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 1 <= args.jobs <= MAX_JOBS:
        print(f"error: --jobs must be between 1 and {MAX_JOBS}", file=sys.stderr)
        return 2
    if not 1 <= args.baseline_max_age <= MAX_BASELINE_AGE_DAYS:
        print(
            f"error: --baseline-max-age must be between 1 and {MAX_BASELINE_AGE_DAYS}",
            file=sys.stderr,
        )
        return 2
    try:
        specs = load_targets(args.targets_file)
        policy = load_policy(args.policy) if args.policy else None
        configured_urls = {spec.url for spec in specs}
        if policy is not None:
            unknown_targets = sorted(set(policy.targets) - configured_urls)
            if unknown_targets:
                raise PolicyError(
                    "Policy overrides do not match configured target URLs: "
                    + ", ".join(unknown_targets)
                )
        if args.fail_on_new != "never" and any(spec.baseline is None for spec in specs):
            raise BatchError("--fail-on-new requires a baseline for every target")
        if args.sarif_directory is not None and (
            args.sarif_directory.is_symlink() or not args.sarif_directory.is_dir()
        ):
            raise BatchError("SARIF directory must be an existing non-symlink directory")
        with ThreadPoolExecutor(max_workers=min(args.jobs, len(specs))) as executor:
            reports = list(
                executor.map(
                    lambda spec: run_target(
                        spec,
                        allow_private=args.allow_private,
                        baseline_max_age=args.baseline_max_age,
                        sarif_directory=args.sarif_directory,
                        source_root=args.source_root,
                        policy=policy,
                    ),
                    specs,
                )
            )
        payload = build_payload(reports)
        if args.summary:
            save_summary(args.summary, render_batch_summary(payload))
    except (BatchError, PolicyError, SummaryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(payload, indent=2) if args.json else render_text(payload))
    if any(report.error is not None for report in reports):
        return 2
    threshold_failed = args.fail_on != "never" and any(
        report.result is not None
        and any(
            SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[args.fail_on]
            for finding in report.result.findings
        )
        for report in reports
    )
    new_finding_failed = args.fail_on_new != "never" and any(
        report.comparison is not None
        and any(
            SEVERITY_ORDER[finding.severity] >= SEVERITY_ORDER[args.fail_on_new]
            for finding in report.comparison.new
        )
        for report in reports
    )
    return 1 if threshold_failed or new_finding_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
