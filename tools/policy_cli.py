#!/usr/bin/env python3
"""Validate audit policies and explain built-in rules without network access."""

from __future__ import annotations

import argparse
import json
import sys

if __package__:
    from .batch_audit import BatchError, load_targets
    from .policy import PolicyError, load_policy
    from .rule_registry import RULES, get_rule
else:
    from batch_audit import BatchError, load_targets
    from policy import PolicyError, load_policy
    from rule_registry import RULES, get_rule


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="Validate a schema-v1 policy offline")
    validate.add_argument("policy", help="Policy JSON path")
    validate.add_argument(
        "--targets",
        help="Optional batch configuration used to verify exact target overrides",
    )
    list_rules = commands.add_parser("list-rules", help="List built-in rule identifiers")
    list_rules.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    explain = commands.add_parser("explain", help="Explain one built-in rule")
    explain.add_argument("rule", help="Rule identifier")
    explain.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate":
            policy = load_policy(args.policy)
            if args.targets:
                configured_urls = {spec.url for spec in load_targets(args.targets)}
                unknown_targets = sorted(set(policy.targets) - configured_urls)
                if unknown_targets:
                    raise PolicyError(
                        "Policy overrides do not match configured target URLs: "
                        + ", ".join(unknown_targets)
                    )
            override_count = len(policy.rules) + sum(
                len(overrides) for overrides in policy.targets.values()
            )
            print(
                f"Policy valid: {override_count} rule overrides, "
                f"{len(policy.targets)} exact target overrides"
            )
            return 0
        if args.command == "list-rules":
            definitions = [RULES[rule] for rule in sorted(RULES)]
            if args.json:
                print(
                    json.dumps(
                        [
                            {
                                "rule": definition.rule,
                                "default_severity": definition.default_severity,
                                "summary": definition.summary,
                            }
                            for definition in definitions
                        ],
                        indent=2,
                    )
                )
            else:
                for definition in definitions:
                    print(f"{definition.rule} [{definition.default_severity}] {definition.summary}")
            return 0
        definition = get_rule(args.rule)
        if args.json:
            print(
                json.dumps(
                    {
                        "rule": definition.rule,
                        "default_severity": definition.default_severity,
                        "summary": definition.summary,
                        "remediation": definition.remediation,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Rule: {definition.rule}")
            print(f"Default severity: {definition.default_severity}")
            print(f"Summary: {definition.summary}")
            print(f"Remediation: {definition.remediation}")
        return 0
    except (PolicyError, BatchError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
