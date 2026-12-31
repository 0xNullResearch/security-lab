#!/usr/bin/env python3
"""Audit common HTTP security headers on an authorized target."""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
from dataclasses import asdict, dataclass
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

if __package__:
    from .findings_baseline import (
        DEFAULT_BASELINE_MAX_AGE_DAYS,
        MAX_BASELINE_AGE_DAYS,
        BaselineComparison,
        BaselineError,
        Finding,
        compare_findings,
        load_baseline,
        save_baseline,
    )
    from .header_checks import evaluate_headers
    from .policy import PolicyError, apply_policy, load_policy
    from .sarif_report import TOOL_VERSION, SarifError, save_sarif
    from .summary_report import SummaryError, render_summary, save_summary
    from .validated_transport import ValidatedHTTPHandler, ValidatedHTTPSHandler
else:
    from findings_baseline import (
        DEFAULT_BASELINE_MAX_AGE_DAYS,
        MAX_BASELINE_AGE_DAYS,
        BaselineComparison,
        BaselineError,
        Finding,
        compare_findings,
        load_baseline,
        save_baseline,
    )
    from header_checks import evaluate_headers
    from policy import PolicyError, apply_policy, load_policy
    from sarif_report import TOOL_VERSION, SarifError, save_sarif
    from summary_report import SummaryError, render_summary, save_summary
    from validated_transport import ValidatedHTTPHandler, ValidatedHTTPSHandler

SEVERITY_ORDER: dict[str, int] = {"never": 99, "high": 3, "medium": 2, "low": 1, "info": 0}
MAX_BODY_BYTES = 1024
MAX_REDIRECTS = 5
USER_AGENT = f"0xNull-Security-Lab/{TOOL_VERSION} (+authorized-header-audit)"


class AuditError(ValueError):
    """A target or transport error safe to show without a traceback."""


@dataclass
class AuditResult:
    target: str
    final_url: str
    status_code: int
    findings: list[Finding]
    policy: dict[str, int] | None = None

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "target": self.target,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "findings": [asdict(finding) for finding in self.findings],
        }
        if self.policy is not None:
            payload["policy"] = self.policy
        return payload


def validate_url(url: str, *, allow_private: bool = False) -> str:
    """Validate a URL and its resolved addresses before making a request."""
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise AuditError("The target URL is invalid") from exc
    if parsed.scheme not in {"http", "https"}:
        raise AuditError("Only http:// and https:// targets are supported")
    if parsed.username or parsed.password:
        raise AuditError("Credentials in URLs are not accepted")
    if not parsed.hostname:
        raise AuditError("The target must include a hostname")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise AuditError("The target contains an invalid port") from exc

    try:
        addresses = socket.getaddrinfo(parsed.hostname, parsed.port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AuditError(f"Cannot resolve target hostname: {parsed.hostname}") from exc

    if not allow_private:
        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])
            if not ip.is_global:
                raise AuditError(
                    f"Non-public target address blocked: {ip}. "
                    "Use --allow-private only for your own lab"
                )
    return url


class SafeRedirectHandler(HTTPRedirectHandler):
    """Validate every redirect and cap the redirect chain."""

    def __init__(self, *, allow_private: bool) -> None:
        self.allow_private = allow_private
        self.redirect_count = 0

    def redirect_request(
        self, req: Request, fp: object, code: int, msg: str, headers: object, newurl: str
    ) -> Request | None:
        self.redirect_count += 1
        if self.redirect_count > MAX_REDIRECTS:
            raise AuditError(f"Redirect limit exceeded ({MAX_REDIRECTS})")
        absolute_url = urljoin(req.full_url, newurl)
        validate_url(absolute_url, allow_private=self.allow_private)
        return super().redirect_request(req, fp, code, msg, headers, absolute_url)


def audit(url: str, *, timeout: float = 10.0, allow_private: bool = False) -> AuditResult:
    """Fetch one target with bounded redirects and evaluate its headers."""
    validate_url(url, allow_private=allow_private)
    if timeout <= 0 or timeout > 60:
        raise AuditError("Timeout must be greater than 0 and no more than 60 seconds")

    request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"})
    opener = build_opener(
        ProxyHandler({}),
        SafeRedirectHandler(allow_private=allow_private),
        ValidatedHTTPHandler(allow_private=allow_private),
        ValidatedHTTPSHandler(allow_private=allow_private),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            response.read(MAX_BODY_BYTES)
            final_url = response.geturl()
            status_code = response.status
            headers = response.headers
    except HTTPError as exc:
        final_url = exc.geturl()
        status_code = exc.code
        headers = exc.headers
        exc.close()
    except (URLError, TimeoutError, OSError, HTTPException) as exc:
        reason = getattr(exc, "reason", type(exc).__name__)
        raise AuditError(f"Request failed: {reason}") from exc

    return AuditResult(
        url, final_url, status_code, evaluate_headers(final_url, status_code, headers)
    )


def render_text(result: AuditResult) -> str:
    lines = [
        f"Target: {result.target}",
        f"Final URL: {result.final_url}",
        f"Status: {result.status_code}",
    ]
    if result.policy is not None:
        lines.append(
            "Policy: "
            f"{result.policy['suppressed']} suppressed, "
            f"{result.policy['severity_overrides']} severity overrides"
        )
    if not result.findings:
        lines.append("No findings from this baseline. This is not a full security assessment.")
    for finding in result.findings:
        lines.extend(
            [
                f"\n[{finding.severity.upper()}] {finding.title}",
                f"  Evidence: {finding.evidence}",
                f"  Fix: {finding.remediation}",
            ]
        )
    lines.append(
        "\nScope: passive response-header review only; no vulnerability is proven or excluded."
    )
    return "\n".join(lines)


def render_comparison(comparison: BaselineComparison) -> str:
    lines = [
        "\nBaseline diff:",
        f"  New: {len(comparison.new)}",
        f"  Resolved: {len(comparison.resolved)}",
        f"  Changed: {len(comparison.changed)}",
        f"  Unchanged: {len(comparison.unchanged)}",
    ]
    for finding in comparison.new:
        lines.append(f"  [NEW/{finding.severity.upper()}] {finding.title}")
    for finding in comparison.resolved:
        lines.append(f"  [RESOLVED/{finding.severity.upper()}] {finding.title}")
    for change in comparison.changed:
        lines.append(
            f"  [CHANGED/{change.after.severity.upper()}] {change.after.title}: "
            f"{change.before.evidence} -> {change.after.evidence}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Authorized HTTP(S) target")
    parser.add_argument(
        "--timeout", type=float, default=10.0, help="Request timeout in seconds (max 60)"
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    parser.add_argument("--sarif", metavar="PATH", help="Atomically write a SARIF 2.1.0 report")
    parser.add_argument("--summary", metavar="PATH", help="Atomically write a Markdown summary")
    parser.add_argument(
        "--sarif-location",
        default="README.md",
        metavar="PATH",
        help="Repository-relative file used to anchor SARIF alerts (default README.md)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/loopback addresses in your own lab",
    )
    parser.add_argument("--fail-on", choices=("never", "high", "medium", "low"), default="never")
    parser.add_argument("--policy", help="Load a schema-v1 expiring rule policy")
    parser.add_argument("--baseline", help="Load a schema v1 baseline and include a finding diff")
    parser.add_argument("--save-baseline", help="Atomically save the current result as a baseline")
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
        help="Exit 1 when a new finding reaches this severity threshold",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 1 <= args.baseline_max_age <= MAX_BASELINE_AGE_DAYS:
        print(
            f"error: --baseline-max-age must be between 1 and {MAX_BASELINE_AGE_DAYS}",
            file=sys.stderr,
        )
        return 2
    if args.fail_on_new != "never" and not args.baseline:
        print("error: --fail-on-new requires --baseline", file=sys.stderr)
        return 2
    if args.sarif_location != "README.md" and not args.sarif:
        print("error: --sarif-location requires --sarif", file=sys.stderr)
        return 2
    try:
        baseline = (
            load_baseline(
                args.baseline,
                expected_target=args.url,
                max_age_days=args.baseline_max_age,
            )
            if args.baseline
            else None
        )
        policy = load_policy(args.policy) if args.policy else None
        result = audit(args.url, timeout=args.timeout, allow_private=args.allow_private)
        if policy is not None:
            result = apply_policy(result, policy)
        comparison = compare_findings(baseline, result.findings) if baseline else None
        if args.sarif:
            save_sarif(
                args.sarif,
                result,
                location=args.sarif_location,
                comparison=comparison,
            )
        if args.summary:
            save_summary(args.summary, render_summary(result, comparison))
        if args.save_baseline:
            save_baseline(args.save_baseline, result)
    except (AuditError, BaselineError, PolicyError, SarifError, SummaryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    payload = result.to_dict()
    if comparison:
        payload["baseline"] = comparison.to_dict()
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        output = render_text(result)
        if comparison:
            output += render_comparison(comparison)
        print(output)
    threshold_failed = args.fail_on != "never" and any(
        SEVERITY_ORDER[item.severity] >= SEVERITY_ORDER[args.fail_on] for item in result.findings
    )
    new_finding_failed = (
        comparison is not None
        and args.fail_on_new != "never"
        and any(
            SEVERITY_ORDER[item.severity] >= SEVERITY_ORDER[args.fail_on_new]
            for item in comparison.new
        )
    )
    return 1 if threshold_failed or new_finding_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
