"""Deterministic, passive checks for HTTP response headers and cookies."""

from __future__ import annotations

import re
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

if __package__:
    from .findings_baseline import SEVERITY_ORDER, Finding, Severity
else:
    from findings_baseline import SEVERITY_ORDER, Finding, Severity

ONE_YEAR_SECONDS = 31_536_000
CSP_NONCE_OR_HASH = re.compile(r"'(?:nonce|sha256|sha384|sha512)-[A-Za-z0-9+/_-]+={0,2}'\Z")


def _stringify_header(value: object) -> str:
    try:
        return str(value)
    except UnicodeError:
        return "<invalid header value>"


def _header_values(headers: object, name: str) -> list[str]:
    return [_stringify_header(value) for value in headers.get_all(name) or []]


def _header_value(headers: object, name: str, default: str | None = None) -> str | None:
    value = headers.get(name)
    return default if value is None else _stringify_header(value)


def _missing_header(name: str, severity: Severity, remediation: str) -> Finding:
    return Finding(
        rule=name.lower().replace("-", "_"),
        severity=severity,
        title=f"Missing {name}",
        evidence=f"The {name} header is absent",
        remediation=remediation,
    )


def _finding(rule: str, severity: Severity, title: str, evidence: str, remediation: str) -> Finding:
    return Finding(rule, severity, title, evidence, remediation)


def _csp_directives(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_directive in value.split(";"):
        tokens = raw_directive.strip().split()
        if tokens:
            directives.setdefault(tokens[0].lower(), tokens[1:])
    return directives


def _evaluate_csp(headers: object) -> tuple[list[Finding], bool]:
    findings: list[Finding] = []
    header_values = _header_values(headers, "Content-Security-Policy")
    policies = [
        policy.strip() for value in header_values for policy in value.split(",") if policy.strip()
    ]
    if not policies:
        return [
            _missing_header(
                "Content-Security-Policy",
                "medium",
                "Define a restrictive CSP; start in report-only mode and remove unsafe sources",
            )
        ], False

    parsed_policies = [_csp_directives(policy) for policy in policies]
    has_frame_ancestors = any("frame-ancestors" in policy for policy in parsed_policies)
    for policy in parsed_policies:
        directive_name = "script-src" if "script-src" in policy else "default-src"
        values = policy.get(directive_name, [])
        if "'unsafe-eval'" in values:
            findings.append(
                _finding(
                    "csp_unsafe_eval",
                    "medium",
                    "CSP allows unsafe-eval",
                    f"{directive_name} contains 'unsafe-eval'",
                    "Remove unsafe-eval and refactor code that depends on string evaluation",
                )
            )
        for inline_directive in ("script-src-elem", "script-src-attr"):
            if inline_directive in policy:
                inline_source = inline_directive
            elif "script-src" in policy:
                inline_source = "script-src"
            else:
                inline_source = "default-src"
            inline_values = policy.get(inline_source, [])
            has_nonce_or_hash = any(
                value == "'strict-dynamic'" or CSP_NONCE_OR_HASH.fullmatch(value)
                for value in inline_values
            )
            if "'unsafe-inline'" in inline_values and not has_nonce_or_hash:
                findings.append(
                    _finding(
                        "csp_unsafe_inline",
                        "low",
                        "CSP allows inline script without a nonce or hash",
                        f"{inline_directive} uses {inline_source} containing 'unsafe-inline'",
                        "Prefer nonces or hashes and remove unsafe-inline where practical",
                    )
                )

    if not any("base-uri" in policy for policy in parsed_policies):
        findings.append(
            _finding(
                "csp_base_uri",
                "low",
                "CSP does not restrict base-uri",
                "No Content-Security-Policy contains a base-uri directive",
                "Add base-uri 'none' or an explicitly required source",
            )
        )
    if not any("object-src" in policy or "default-src" in policy for policy in parsed_policies):
        findings.append(
            _finding(
                "csp_object_src",
                "low",
                "CSP does not restrict object sources",
                "No object-src or fallback default-src directive is present",
                "Add object-src 'none' unless embedded objects are required",
            )
        )
    return findings, has_frame_ancestors


def _evaluate_hsts(url_scheme: str, headers: object) -> list[Finding]:
    if url_scheme != "https":
        return []
    value = _header_value(headers, "Strict-Transport-Security")
    if not value:
        return [
            _missing_header(
                "Strict-Transport-Security",
                "medium",
                "Serve HSTS after verifying HTTPS across all required subdomains",
            )
        ]

    directives = [item.strip().lower() for item in value.split(";")]
    max_age_values = []
    for directive in directives:
        name, separator, directive_value = directive.partition("=")
        if separator and name.strip() == "max-age":
            max_age_values.append(directive_value.strip())
    raw_max_age = max_age_values[0] if len(max_age_values) == 1 else ""
    if len(raw_max_age) >= 2 and raw_max_age.startswith('"') and raw_max_age.endswith('"'):
        raw_max_age = re.sub(r"\\(.)", r"\1", raw_max_age[1:-1])
    if not raw_max_age.isascii() or not raw_max_age.isdigit() or not 1 <= len(raw_max_age) <= 10:
        return [
            _finding(
                "hsts_invalid",
                "medium",
                "HSTS has no single valid max-age",
                f"Strict-Transport-Security: {value[:160]}",
                "Set one numeric max-age, preferably at least 31536000 seconds",
            )
        ]
    max_age = int(raw_max_age)
    if max_age == 0:
        return [
            _finding(
                "hsts_disabled",
                "medium",
                "HSTS is disabled by max-age=0",
                "Strict-Transport-Security contains max-age=0",
                "Re-enable HSTS only after confirming HTTPS availability",
            )
        ]
    if max_age < ONE_YEAR_SECONDS:
        return [
            _finding(
                "hsts_max_age",
                "low",
                "HSTS max-age is shorter than one year",
                f"max-age={max_age}; recommended baseline is {ONE_YEAR_SECONDS}",
                "Consider max-age=31536000 or longer after validating HTTPS deployment",
            )
        ]
    return []


def _evaluate_cookies(url_scheme: str, headers: object) -> list[Finding]:
    findings: list[Finding] = []
    for index, cookie_header in enumerate(_header_values(headers, "Set-Cookie"), start=1):
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except (CookieError, ValueError):
            cookie = SimpleCookie()
        if not cookie:
            findings.append(
                _finding(
                    "cookie_parse",
                    "info",
                    f"Cookie header {index} was not parsed",
                    "The Set-Cookie syntax is non-standard or contains no cookie",
                    "Review the cookie manually",
                )
            )
            continue

        for name, morsel in cookie.items():
            label = f"Cookie {name[:64]}"
            secure = bool(morsel["secure"])
            same_site = morsel["samesite"].lower()
            if url_scheme == "https" and not secure:
                findings.append(
                    _finding(
                        "cookie_secure",
                        "medium",
                        f"{label} lacks Secure",
                        "The Secure attribute is absent on an HTTPS response",
                        "Set Secure on cookies sent over HTTPS",
                    )
                )
            if not morsel["httponly"]:
                findings.append(
                    _finding(
                        "cookie_httponly",
                        "low",
                        f"{label} lacks HttpOnly",
                        "The HttpOnly attribute is absent",
                        "Set HttpOnly unless client-side JavaScript strictly requires access",
                    )
                )
            if same_site == "none":
                if not secure:
                    findings.append(
                        _finding(
                            "cookie_samesite_none_secure",
                            "medium",
                            f"{label} uses SameSite=None without Secure",
                            "SameSite=None cookies require the Secure attribute",
                            "Set Secure or use SameSite=Lax/Strict when "
                            "cross-site access is unnecessary",
                        )
                    )
            elif same_site not in {"lax", "strict"}:
                findings.append(
                    _finding(
                        "cookie_samesite",
                        "low",
                        f"{label} needs SameSite review",
                        f"SameSite={same_site or 'absent'}",
                        "Prefer SameSite=Lax or Strict; use None only for "
                        "a documented cross-site need",
                    )
                )
            if name.startswith("__Host-") and (
                not secure or morsel["path"] != "/" or bool(morsel["domain"])
            ):
                findings.append(
                    _finding(
                        "cookie_host_prefix",
                        "medium",
                        f"{label} violates __Host- requirements",
                        "__Host- cookies require Secure, Path=/, and no Domain attribute",
                        "Set Secure and Path=/, and remove the Domain attribute",
                    )
                )
            if name.startswith("__Secure-") and not secure:
                findings.append(
                    _finding(
                        "cookie_secure_prefix",
                        "medium",
                        f"{label} violates __Secure- requirements",
                        "__Secure- cookies require the Secure attribute",
                        "Set Secure or rename the cookie",
                    )
                )
    return findings


def evaluate_headers(url: str, status_code: int, headers: object) -> list[Finding]:
    """Evaluate response headers without interpreting HTML or executing content."""
    del status_code  # Reserved for future status-aware rules without changing the public API.
    parsed = urlsplit(url)
    findings, has_frame_ancestors = _evaluate_csp(headers)
    findings.extend(_evaluate_hsts(parsed.scheme, headers))
    findings.extend(_evaluate_cookies(parsed.scheme, headers))

    content_type_options = _header_value(headers, "X-Content-Type-Options")
    if not content_type_options:
        findings.append(
            _missing_header(
                "X-Content-Type-Options",
                "low",
                "Set X-Content-Type-Options: nosniff",
            )
        )
    elif content_type_options.strip().lower() != "nosniff":
        findings.append(
            _finding(
                "x_content_type_options_invalid",
                "low",
                "X-Content-Type-Options is not nosniff",
                f"X-Content-Type-Options: {content_type_options[:120]}",
                "Replace the value with nosniff",
            )
        )

    x_frame_options = _header_value(headers, "X-Frame-Options")
    if x_frame_options and x_frame_options.strip().upper() not in {"DENY", "SAMEORIGIN"}:
        findings.append(
            _finding(
                "x_frame_options_invalid",
                "low",
                "X-Frame-Options has an unsupported value",
                f"X-Frame-Options: {x_frame_options[:120]}",
                "Use DENY or SAMEORIGIN, preferably with CSP frame-ancestors",
            )
        )
    if not has_frame_ancestors and not x_frame_options:
        findings.append(
            _finding(
                "clickjacking_protection",
                "low",
                "No explicit clickjacking protection",
                "Neither CSP frame-ancestors nor X-Frame-Options is present",
                "Add frame-ancestors or X-Frame-Options if the page must not be framed",
            )
        )

    if not headers.get("Referrer-Policy"):
        findings.append(
            _missing_header(
                "Referrer-Policy",
                "low",
                "Set an explicit policy such as strict-origin-when-cross-origin",
            )
        )
    if not headers.get("Permissions-Policy"):
        findings.append(
            _missing_header(
                "Permissions-Policy",
                "low",
                "Disable unused browser capabilities with an explicit Permissions-Policy",
            )
        )

    allowed_origins = [
        value.strip() for value in _header_values(headers, "Access-Control-Allow-Origin")
    ]
    credentials = (
        (_header_value(headers, "Access-Control-Allow-Credentials", "") or "").strip().lower()
    )
    if "*" in allowed_origins and credentials == "true":
        findings.append(
            _finding(
                "cors_wildcard_credentials",
                "medium",
                "CORS combines wildcard origin with credentials",
                "Access-Control-Allow-Origin is * while Allow-Credentials is true",
                "Use an explicit trusted origin or disable credentialed access",
            )
        )

    for header_name in ("Server", "X-Powered-By"):
        value = _header_value(headers, header_name)
        if value:
            findings.append(
                _finding(
                    "technology_disclosure",
                    "info",
                    f"{header_name} is exposed",
                    f"{header_name}: {value[:120]}",
                    "Remove unnecessary product and version details where practical",
                )
            )

    return sorted(
        findings,
        key=lambda item: (
            -SEVERITY_ORDER[item.severity],
            item.rule,
            item.title,
            item.evidence,
        ),
    )
