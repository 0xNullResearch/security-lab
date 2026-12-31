"""Built-in rule metadata for offline discovery and policy validation."""

from __future__ import annotations

from dataclasses import dataclass

if __package__:
    from .findings_baseline import Severity
else:
    from findings_baseline import Severity


@dataclass(frozen=True)
class RuleDefinition:
    rule: str
    default_severity: Severity
    summary: str
    remediation: str


def _rule(
    rule: str,
    severity: Severity,
    summary: str,
    remediation: str,
) -> RuleDefinition:
    return RuleDefinition(rule, severity, summary, remediation)


RULES = {
    definition.rule: definition
    for definition in (
        _rule(
            "content_security_policy",
            "medium",
            "Content-Security-Policy is absent",
            "Define a restrictive CSP; start in report-only mode and remove unsafe sources",
        ),
        _rule(
            "csp_unsafe_eval",
            "medium",
            "The effective script policy permits unsafe-eval",
            "Remove unsafe-eval and refactor code that depends on string evaluation",
        ),
        _rule(
            "csp_unsafe_inline",
            "low",
            "Inline script is allowed without a valid nonce, hash, or strict-dynamic",
            "Prefer nonces or hashes and remove unsafe-inline where practical",
        ),
        _rule(
            "csp_base_uri",
            "low",
            "No CSP restricts base-uri",
            "Add base-uri 'none' or an explicitly required source",
        ),
        _rule(
            "csp_object_src",
            "low",
            "No CSP restricts object sources through object-src or default-src",
            "Add object-src 'none' unless embedded objects are required",
        ),
        _rule(
            "clickjacking_protection",
            "low",
            "Neither CSP frame-ancestors nor X-Frame-Options is present",
            "Add frame-ancestors or X-Frame-Options if the page must not be framed",
        ),
        _rule(
            "strict_transport_security",
            "medium",
            "Strict-Transport-Security is absent on an HTTPS response",
            "Serve HSTS after verifying HTTPS across all required subdomains",
        ),
        _rule(
            "hsts_invalid",
            "medium",
            "HSTS does not contain one valid max-age value",
            "Set one numeric max-age, preferably at least 31536000 seconds",
        ),
        _rule(
            "hsts_disabled",
            "medium",
            "HSTS is disabled through max-age=0",
            "Re-enable HSTS only after confirming HTTPS availability",
        ),
        _rule(
            "hsts_max_age",
            "low",
            "HSTS max-age is shorter than one year",
            "Consider max-age=31536000 or longer after validating HTTPS deployment",
        ),
        _rule(
            "x_content_type_options",
            "low",
            "X-Content-Type-Options is absent",
            "Set X-Content-Type-Options: nosniff",
        ),
        _rule(
            "x_content_type_options_invalid",
            "low",
            "X-Content-Type-Options has a value other than nosniff",
            "Replace the value with nosniff",
        ),
        _rule(
            "x_frame_options_invalid",
            "low",
            "X-Frame-Options has an unsupported value",
            "Use DENY or SAMEORIGIN, preferably with CSP frame-ancestors",
        ),
        _rule(
            "referrer_policy",
            "low",
            "Referrer-Policy is absent",
            "Set an explicit policy such as strict-origin-when-cross-origin",
        ),
        _rule(
            "permissions_policy",
            "low",
            "Permissions-Policy is absent",
            "Disable unused browser capabilities with an explicit Permissions-Policy",
        ),
        _rule(
            "cookie_parse",
            "info",
            "A Set-Cookie value could not be parsed",
            "Review the non-standard cookie syntax manually",
        ),
        _rule(
            "cookie_secure",
            "medium",
            "An HTTPS cookie lacks Secure",
            "Set Secure on cookies sent over HTTPS",
        ),
        _rule(
            "cookie_httponly",
            "low",
            "A cookie lacks HttpOnly",
            "Set HttpOnly unless client-side JavaScript strictly requires access",
        ),
        _rule(
            "cookie_samesite",
            "low",
            "A cookie needs SameSite review",
            "Prefer SameSite=Lax or Strict; use None only for a documented cross-site need",
        ),
        _rule(
            "cookie_samesite_none_secure",
            "medium",
            "SameSite=None is used without Secure",
            "Set Secure or use SameSite=Lax/Strict when cross-site access is unnecessary",
        ),
        _rule(
            "cookie_host_prefix",
            "medium",
            "A __Host- cookie violates its required attributes",
            "Set Secure and Path=/, and remove the Domain attribute",
        ),
        _rule(
            "cookie_secure_prefix",
            "medium",
            "A __Secure- cookie lacks Secure",
            "Set Secure or rename the cookie",
        ),
        _rule(
            "cors_wildcard_credentials",
            "medium",
            "CORS combines a wildcard origin with credentials",
            "Use an explicit trusted origin or disable credentialed access",
        ),
        _rule(
            "technology_disclosure",
            "info",
            "Server or X-Powered-By exposes technology details",
            "Remove unnecessary product and version details where practical",
        ),
    )
}


def get_rule(rule: str) -> RuleDefinition:
    try:
        return RULES[rule]
    except KeyError as exc:
        raise ValueError(f"Unknown rule: {rule}") from exc
