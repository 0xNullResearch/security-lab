"""SARIF 2.1.0 export with deterministic identities and safe file writes."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, unquote

if TYPE_CHECKING:
    from .findings_baseline import BaselineComparison, Finding
    from .http_headers_audit import AuditResult

TOOL_NAME = "0xNull HTTP Headers Audit"
TOOL_VERSION = "1.4.0"
TOOL_INFORMATION_URI = "https://github.com/0xNullResearch/security-lab"
RULE_HELP_URI = f"{TOOL_INFORMATION_URI}/blob/main/docs/rules.md"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_SARIF_BYTES = 1024 * 1024
MAX_FINGERPRINT_SOURCE_BYTES = 4 * 1024 * 1024
FINGERPRINT_BLOCK_SIZE = 100
FINGERPRINT_MODULUS = 37
FINGERPRINT_EOF = 65535
UINT64_MASK = (1 << 64) - 1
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


def _primary_location_line_hash(source: str, target_line: int = 1) -> str:
    """Match the codeql-action rolling hash, including UTF-16 code-unit semantics."""
    if target_line < 1:
        raise ValueError("Fingerprint target line must be positive")
    window = [0] * FINGERPRINT_BLOCK_SIZE
    line_numbers = [-1] * FINGERPRINT_BLOCK_SIZE
    hash_counts: dict[str, int] = {}
    first_mod = pow(FINGERPRINT_MODULUS, FINGERPRINT_BLOCK_SIZE, 1 << 64)
    hash_raw = 0
    index = 0
    line_number = 0
    line_start = True
    previous_cr = False
    matched: str | None = None

    def output_hash() -> None:
        nonlocal matched
        hash_value = f"{hash_raw:x}"
        occurrence = hash_counts.get(hash_value, 0) + 1
        hash_counts[hash_value] = occurrence
        if line_numbers[index] == target_line:
            matched = f"{hash_value}:{occurrence}"
        line_numbers[index] = -1

    def update_hash(current: int) -> None:
        nonlocal hash_raw, index
        begin = window[index]
        window[index] = current
        hash_raw = (FINGERPRINT_MODULUS * hash_raw + current - first_mod * begin) & UINT64_MASK
        index = (index + 1) % FINGERPRINT_BLOCK_SIZE

    def process_character(current: int) -> None:
        nonlocal line_number, line_start, previous_cr
        if current in {9, 32} or (previous_cr and current == 10):
            previous_cr = False
            return
        if current == 13:
            current = 10
            previous_cr = True
        else:
            previous_cr = False
        if line_numbers[index] != -1:
            output_hash()
        if line_start:
            line_start = False
            line_number += 1
            line_numbers[index] = line_number
        if current == 10:
            line_start = True
        update_hash(current)

    encoded = source.encode("utf-16-le")
    for offset in range(0, len(encoded), 2):
        process_character(encoded[offset] | (encoded[offset + 1] << 8))
    process_character(FINGERPRINT_EOF)
    for _ in range(FINGERPRINT_BLOCK_SIZE):
        if line_numbers[index] != -1:
            output_hash()
        update_hash(0)
    if matched is None:
        raise SarifError("SARIF fingerprint source does not contain the requested line")
    return matched


def _source_fingerprint(location: str, source_root: str | Path) -> str | None:
    """Hash a bounded in-repository source, or let upload-sarif backfill it."""
    try:
        root = Path(source_root).resolve(strict=True)
        source_path = (root / unquote(location)).resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not source_path.is_relative_to(root) or not source_path.is_file():
        return None
    try:
        with source_path.open("rb") as handle:
            data = handle.read(MAX_FINGERPRINT_SOURCE_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_FINGERPRINT_SOURCE_BYTES:
        return None
    return _primary_location_line_hash(data.decode("utf-8", errors="replace"))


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
    source_root: str | Path = ".",
) -> dict[str, Any]:
    """Convert one completed audit into a single-run SARIF document."""
    artifact_uri = normalize_location(location)
    fingerprint = _source_fingerprint(artifact_uri, source_root)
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
                **(
                    {"partialFingerprints": {"primaryLocationLineHash": fingerprint}}
                    if fingerprint is not None
                    else {}
                ),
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
    source_root: str | Path = ".",
) -> None:
    """Write a bounded SARIF document atomically without replacing a symlink."""
    sarif_path = Path(path)
    if sarif_path.is_symlink():
        raise SarifError("Refusing to replace a symbolic-link SARIF report")
    if not sarif_path.parent.is_dir():
        raise SarifError(f"SARIF directory does not exist: {sarif_path.parent}")
    payload = build_sarif(
        result,
        location=location,
        comparison=comparison,
        source_root=source_root,
    )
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
