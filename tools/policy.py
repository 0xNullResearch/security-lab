"""Strict, expiring rule policies for single-target and batch audits."""

from __future__ import annotations

import json
import re
import stat
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

if __package__:
    from .findings_baseline import SEVERITY_ORDER, Finding, Severity
    from .rule_registry import RULES
else:
    from findings_baseline import SEVERITY_ORDER, Finding, Severity
    from rule_registry import RULES

if TYPE_CHECKING:
    from .http_headers_audit import AuditResult

POLICY_SCHEMA_VERSION = 1
MAX_POLICY_BYTES = 256 * 1024
MAX_POLICY_RULES = 64
MAX_REASON_CHARACTERS = 500
MAX_TARGET_CHARACTERS = 2048
DATE_VALUE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
PolicyAction = Literal["report", "suppress"]


class PolicyError(ValueError):
    """A policy validation error safe to show without a traceback."""


@dataclass(frozen=True)
class RulePolicy:
    action: PolicyAction
    reason: str
    expires: date
    severity: Severity | None = None


@dataclass(frozen=True)
class Policy:
    rules: dict[str, RulePolicy]
    targets: dict[str, dict[str, RulePolicy]]


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _parse_expiration(value: object, rule: str, today: date) -> date:
    if not isinstance(value, str) or not DATE_VALUE.fullmatch(value):
        raise PolicyError(f"Rule {rule} expires must use YYYY-MM-DD")
    try:
        expires = date.fromisoformat(value)
    except ValueError as exc:
        raise PolicyError(f"Rule {rule} has an invalid expiration date") from exc
    if expires <= today:
        raise PolicyError(f"Rule {rule} policy expired on {expires.isoformat()}")
    return expires


def _parse_rule_policy(raw: object, rule: str, today: date) -> RulePolicy:
    if rule not in RULES:
        raise PolicyError(f"Unknown rule in policy: {rule}")
    if not isinstance(raw, dict):
        raise PolicyError(f"Rule {rule} policy must be a JSON object")
    allowed = {"action", "severity", "reason", "expires"}
    if not set(raw) <= allowed or not {"action", "reason", "expires"} <= set(raw):
        raise PolicyError(f"Rule {rule} requires action, reason, and expires")
    action = raw["action"]
    if not isinstance(action, str) or action not in {"report", "suppress"}:
        raise PolicyError(f"Rule {rule} action must be report or suppress")
    reason = raw["reason"]
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_CHARACTERS:
        raise PolicyError(f"Rule {rule} reason must contain 1-{MAX_REASON_CHARACTERS} characters")
    severity = raw.get("severity")
    if severity is not None and (not isinstance(severity, str) or severity not in SEVERITY_ORDER):
        raise PolicyError(f"Rule {rule} has an unsupported severity")
    if action == "suppress" and severity is not None:
        raise PolicyError(f"Rule {rule} suppression cannot override severity")
    return RulePolicy(
        action=action,
        reason=reason.strip(),
        expires=_parse_expiration(raw["expires"], rule, today),
        severity=severity,
    )


def _parse_rule_map(raw: object, today: date) -> dict[str, RulePolicy]:
    if not isinstance(raw, dict) or len(raw) > MAX_POLICY_RULES:
        raise PolicyError(f"Policy rules must be an object with at most {MAX_POLICY_RULES} entries")
    return {
        rule: _parse_rule_policy(value, rule, today)
        for rule, value in sorted(raw.items(), key=lambda item: item[0])
    }


def load_policy(
    path: str | Path,
    *,
    now: datetime | None = None,
) -> Policy:
    """Load a bounded policy and reject expired or ambiguous overrides."""
    policy_path = Path(path)
    if policy_path.is_symlink():
        raise PolicyError("Symbolic-link policies are not accepted")
    try:
        file_stat = policy_path.stat()
        if not stat.S_ISREG(file_stat.st_mode):
            raise PolicyError("Policy path is not a regular file")
        if file_stat.st_size > MAX_POLICY_BYTES:
            raise PolicyError(f"Policy exceeds the {MAX_POLICY_BYTES}-byte limit")
        payload = json.loads(
            policy_path.read_text(encoding="utf-8"),
            object_pairs_hook=_object_without_duplicates,
        )
    except PolicyError:
        raise
    except FileNotFoundError as exc:
        raise PolicyError(f"Policy not found: {policy_path}") from exc
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Cannot read policy: {policy_path}") from exc

    if not isinstance(payload, dict) or not set(payload) <= {"schema_version", "rules", "targets"}:
        raise PolicyError("Policy contains unsupported fields")
    if payload.get("schema_version") != POLICY_SCHEMA_VERSION:
        raise PolicyError(f"Policy schema_version must be {POLICY_SCHEMA_VERSION}")
    today = (now or datetime.now(UTC)).astimezone(UTC).date()
    rules = _parse_rule_map(payload.get("rules", {}), today)
    raw_targets = payload.get("targets", {})
    if not isinstance(raw_targets, dict) or len(raw_targets) > 64:
        raise PolicyError("Policy targets must be an object with at most 64 entries")
    targets: dict[str, dict[str, RulePolicy]] = {}
    for target, raw_override in sorted(raw_targets.items()):
        if (
            not isinstance(target, str)
            or not target
            or len(target) > MAX_TARGET_CHARACTERS
            or "\x00" in target
        ):
            raise PolicyError("Policy target keys must be exact non-empty URLs")
        try:
            parsed_target = urlsplit(target)
            _ = parsed_target.port
        except ValueError as exc:
            raise PolicyError(f"Policy target is not a valid URL: {target}") from exc
        if (
            parsed_target.scheme not in {"http", "https"}
            or not parsed_target.hostname
            or parsed_target.username
            or parsed_target.password
        ):
            raise PolicyError(f"Policy target must be an exact HTTP(S) URL: {target}")
        if not isinstance(raw_override, dict) or set(raw_override) != {"rules"}:
            raise PolicyError(f"Policy target {target} must contain only rules")
        targets[target] = _parse_rule_map(raw_override["rules"], today)
    return Policy(rules=rules, targets=targets)


def apply_policy(result: AuditResult, policy: Policy) -> AuditResult:
    """Apply exact-target overrides and record their effect in the JSON result."""
    overrides = dict(policy.rules)
    overrides.update(policy.targets.get(result.target, {}))
    findings: list[Finding] = []
    suppressed = 0
    severity_overrides = 0
    for finding in result.findings:
        override = overrides.get(finding.rule)
        if override is None:
            findings.append(finding)
            continue
        if override.action == "suppress":
            suppressed += 1
            continue
        if override.severity is not None and override.severity != finding.severity:
            finding = replace(finding, severity=override.severity)
            severity_overrides += 1
        findings.append(finding)
    result.findings = sorted(
        findings,
        key=lambda item: (
            -SEVERITY_ORDER[item.severity],
            item.rule,
            item.title,
            item.evidence,
        ),
    )
    result.policy = {"suppressed": suppressed, "severity_overrides": severity_overrides}
    return result
