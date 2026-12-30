"""SARIF 2.1.0 export with deterministic identities and safe file writes."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from .findings_baseline import BaselineComparison, Finding
    from .http_headers_audit import AuditResult

TOOL_NAME = "0xNull HTTP Headers Audit"
TOOL_VERSION = "1.2.0"
TOOL_INFORMATION_URI = "https://github.com/0xNullResearch/security-lab"
RULE_HELP_URI = f"{TOOL_INFORMATION_URI}#control-coverage"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_SARIF_BYTES = 1024 * 1024
SARIF_LEVELS = {
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}
SECURITY_SEVERITIES = {
    "high": "8.0",
    "medium": "5.0",
    "low": "2.0",
    "info": "0.0",
}


class SarifError(ValueError):
    """A SARIF validation or file operation error safe to show to the user."""


def normalize_location(value: str) -> str:
    """Return a repository-relative URI used only as a code-scanning alert anchor."""
    if not value or value != value.strip() or len(value) > 500:
        raise SarifError("SARIF location must be a non-empty path of at most 500 characters")
    if "\\" in value or "\x00" in value or ":" in value:
        raise SarifError("SARIF location must be a repository-relative POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise SarifError("SARIF location cannot be absolute or traverse parent directories")
    normalized = path.as_posix()
    if normalized in {"", "."}:
        raise SarifError("SARIF location must identify a repository file")
    return quote(normalized, safe="/-._~")


def _fingerprint(result: AuditResult, finding: Finding, location: str) -> str:
    identity = "\n".join(
        (
            result.final_url,
            finding.rule,
            finding.title,
            finding.evidence,
            location,
        )
    )
    return f"{hashlib.sha256(identity.encode('utf-8')).hexdigest()}:1"


def _rule(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.rule,
        "name": finding.rule,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.evidence},
        "helpUri": RULE_HELP_URI,
        "help": {
            "text": (
                f"{finding.remediation}. This is a passive HTTP observation, "
                "not proof of exploitability."
            )
        },
        "defaultConfiguration": {"level": SARIF_LEVELS[finding.severity]},
        "properties": {
            "precision": "high",
            "security-severity": SECURITY_SEVERITIES[finding.severity],
            "tags": ["security", "http", "headers"],
        },
    }


def build_sarif(
    result: AuditResult,
    *,
    location: str,
    comparison: BaselineComparison | None = None,
) -> dict[str, Any]:
    """Convert one completed audit into a single-run SARIF document."""
    artifact_uri = normalize_location(location)
    unique_findings = {finding.rule: finding for finding in result.findings}
    rules = [_rule(unique_findings[rule]) for rule in sorted(unique_findings)]
    rule_indexes = {rule["id"]: index for index, rule in enumerate(rules)}
    results = []
    for finding in result.findings:
        results.append(
            {
                "ruleId": finding.rule,
                "ruleIndex": rule_indexes[finding.rule],
                "level": SARIF_LEVELS[finding.severity],
                "message": {
                    "text": (
                        f"{finding.title}. Evidence: {finding.evidence}. "
                        f"Remediation: {finding.remediation}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        },
                        "message": {
                            "text": (
                                f"HTTP observation for {result.final_url}. "
                                "The repository file is an alert anchor, not the audited response."
                            )
                        },
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(result, finding, artifact_uri)
                },
                "properties": {
                    "target": result.target,
                    "finalUrl": result.final_url,
                    "severity": finding.severity,
                },
            }
        )
    run_properties: dict[str, Any] = {
        "target": result.target,
        "finalUrl": result.final_url,
        "httpStatusCode": result.status_code,
        "scope": "Passive HTTP response-header review only",
    }
    if comparison is not None:
        run_properties["baseline"] = comparison.to_dict()["summary"]
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "columnKind": "unicodeCodePoints",
                "invocations": [{"executionSuccessful": True}],
                "results": results,
                "properties": run_properties,
            }
        ],
    }


def save_sarif(
    path: str | Path,
    result: AuditResult,
    *,
    location: str,
    comparison: BaselineComparison | None = None,
) -> None:
    """Write a bounded SARIF document atomically without replacing a symlink."""
    sarif_path = Path(path)
    if sarif_path.is_symlink():
        raise SarifError("Refusing to replace a symbolic-link SARIF report")
    if not sarif_path.parent.is_dir():
        raise SarifError(f"SARIF directory does not exist: {sarif_path.parent}")
    payload = build_sarif(result, location=location, comparison=comparison)
    serialized = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    if len(serialized) > MAX_SARIF_BYTES:
        raise SarifError(f"SARIF output exceeds the {MAX_SARIF_BYTES}-byte limit")
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=sarif_path.parent,
            prefix=f".{sarif_path.name}.",
            delete=False,
        ) as temporary:
            temporary_name = temporary.name
            temporary.write(serialized)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, sarif_path)
    except OSError as exc:
        if temporary_name:
            with contextlib.suppress(OSError):
                Path(temporary_name).unlink(missing_ok=True)
        raise SarifError(f"Cannot save SARIF report: {sarif_path}") from exc
