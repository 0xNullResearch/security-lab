from __future__ import annotations

from email.message import Message

import pytest

from tools.findings_baseline import SEVERITY_ORDER
from tools.header_checks import evaluate_headers

HARDENED_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def make_headers(**values: str) -> Message:
    headers = Message()
    for name, value in values.items():
        headers[name.replace("_", "-")] = value
    return headers


def rules(headers: Message, scheme: str = "https") -> set[str]:
    return {item.rule for item in evaluate_headers(f"{scheme}://example.com", 200, headers)}


def test_hardened_https_response_has_no_security_findings() -> None:
    headers = make_headers(**HARDENED_HEADERS)

    findings = evaluate_headers("https://example.com", 200, headers)

    assert not [item for item in findings if item.severity != "info"]


@pytest.mark.parametrize(
    ("value", "expected_rule"),
    [
        ("max-age=31536000", "no-finding"),
        ('max-age="31536000"', "no-finding"),
        ("max-age = 31536000", "no-finding"),
        ("max-age\t=\t31536000", "no-finding"),
        ('max-age="31536000', "hsts_invalid"),
        ("max-age=3600", "hsts_max_age"),
        ("max-age=0", "hsts_disabled"),
        ("includeSubDomains", "hsts_invalid"),
        ("max-age=abc", "hsts_invalid"),
        ("max-age=²", "hsts_invalid"),
        (f"max-age={'9' * 5000}", "hsts_invalid"),
        ("max-age=100; max-age=200", "hsts_invalid"),
    ],
)
def test_hsts_is_parsed_semantically(value: str, expected_rule: str) -> None:
    values = dict(HARDENED_HEADERS)
    values["Strict-Transport-Security"] = value

    actual_rules = rules(make_headers(**values))

    assert (
        (expected_rule in actual_rules)
        if expected_rule != "no-finding"
        else not any(rule.startswith("hsts_") for rule in actual_rules)
    )


def test_csp_script_directives_and_missing_defense_in_depth() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers.replace_header(
        "Content-Security-Policy",
        "script-src 'self' 'unsafe-eval' 'unsafe-inline'; style-src 'self'",
    )

    actual_rules = rules(headers)

    assert "csp_unsafe_eval" in actual_rules
    assert "csp_unsafe_inline" in actual_rules
    assert "csp_base_uri" in actual_rules
    assert "csp_object_src" in actual_rules


def test_csp_nonce_makes_unsafe_inline_inert_for_modern_browsers() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers.replace_header(
        "Content-Security-Policy",
        HARDENED_HEADERS["Content-Security-Policy"].replace(
            "script-src 'self'", "script-src 'self' 'unsafe-inline' 'nonce-test'"
        ),
    )

    assert "csp_unsafe_inline" not in rules(headers)


@pytest.mark.parametrize("expression", ["'nonce-'", "'sha256-'", "'nonce-***'"])
def test_invalid_nonce_or_hash_does_not_hide_unsafe_inline(expression: str) -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers.replace_header(
        "Content-Security-Policy",
        HARDENED_HEADERS["Content-Security-Policy"].replace(
            "script-src 'self'", f"script-src 'self' 'unsafe-inline' {expression}"
        ),
    )

    assert "csp_unsafe_inline" in rules(headers)


def test_duplicate_csp_directive_cannot_hide_unsafe_inline() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers.replace_header(
        "Content-Security-Policy",
        "script-src 'unsafe-inline'; script-src 'nonce-ignored'",
    )

    assert "csp_unsafe_inline" in rules(headers)


def test_explicit_script_src_overrides_default_src_but_fallback_still_applies() -> None:
    override = make_headers(**HARDENED_HEADERS)
    override.replace_header(
        "Content-Security-Policy",
        "default-src 'self' 'unsafe-inline' 'unsafe-eval'; script-src 'self'",
    )
    fallback = make_headers(**HARDENED_HEADERS)
    fallback.replace_header(
        "Content-Security-Policy", "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
    )

    override_rules = rules(override)
    fallback_rules = rules(fallback)

    assert "csp_unsafe_inline" not in override_rules
    assert "csp_unsafe_eval" not in override_rules
    assert "csp_unsafe_inline" in fallback_rules
    assert "csp_unsafe_eval" in fallback_rules


@pytest.mark.parametrize("directive", ["script-src-elem", "script-src-attr"])
def test_specific_inline_script_directives_are_evaluated(directive: str) -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers.replace_header(
        "Content-Security-Policy",
        f"default-src 'self'; script-src 'self'; {directive} 'unsafe-inline'",
    )

    assert "csp_unsafe_inline" in rules(headers)


def test_comma_separated_csp_policies_are_evaluated_independently() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers.replace_header(
        "Content-Security-Policy",
        "default-src 'self'; object-src 'none'; base-uri 'none', frame-ancestors 'none'",
    )
    del headers["X-Frame-Options"]

    actual_rules = rules(headers)

    assert "clickjacking_protection" not in actual_rules
    assert "csp_base_uri" not in actual_rules
    assert "csp_object_src" not in actual_rules


def test_cookie_prefixes_and_samesite_none_are_validated() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers["Set-Cookie"] = "__Host-session=value; Path=/admin; Domain=example.com; SameSite=None"
    headers.add_header("Set-Cookie", "__Secure-token=value; SameSite=Lax; HttpOnly")

    actual_rules = rules(headers)

    assert "cookie_host_prefix" in actual_rules
    assert "cookie_secure_prefix" in actual_rules
    assert "cookie_samesite_none_secure" in actual_rules
    assert "cookie_secure" in actual_rules


def test_valid_cross_site_and_host_cookies_do_not_get_samesite_findings() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers["Set-Cookie"] = "cross_site=value; Secure; HttpOnly; SameSite=None"
    headers.add_header(
        "Set-Cookie", "__Host-session=value; Secure; HttpOnly; SameSite=Strict; Path=/"
    )

    actual_rules = rules(headers)

    assert "cookie_samesite" not in actual_rules
    assert "cookie_samesite_none_secure" not in actual_rules
    assert "cookie_host_prefix" not in actual_rules


def test_invalid_cookie_is_an_info_observation() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers["Set-Cookie"] = "not-a-cookie"

    findings = evaluate_headers("https://example.com", 200, headers)
    parse_findings = [item for item in findings if item.rule == "cookie_parse"]

    assert len(parse_findings) == 1
    assert parse_findings[0].severity == "info"


def test_invalid_frame_and_mime_sniffing_controls_are_distinguished() -> None:
    headers = make_headers(**HARDENED_HEADERS)
    headers.replace_header("X-Content-Type-Options", "yes")
    headers.replace_header("X-Frame-Options", "ALLOWALL")
    del headers["Content-Security-Policy"]

    actual_rules = rules(headers)

    assert "x_content_type_options_invalid" in actual_rules
    assert "x_frame_options_invalid" in actual_rules
    assert "clickjacking_protection" not in actual_rules


def test_missing_frame_protection_and_unsafe_cors_are_reported() -> None:
    values = dict(HARDENED_HEADERS)
    values["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; base-uri 'none'"
    del values["X-Frame-Options"]
    headers = make_headers(**values)
    headers["Access-Control-Allow-Origin"] = "*"
    headers["Access-Control-Allow-Credentials"] = "true"

    actual_rules = rules(headers)

    assert "clickjacking_protection" in actual_rules
    assert "cors_wildcard_credentials" in actual_rules


def test_findings_have_deterministic_severity_and_rule_order() -> None:
    headers = make_headers()

    findings = evaluate_headers("https://example.com", 200, headers)
    keys = [
        (-SEVERITY_ORDER[item.severity], item.rule, item.title, item.evidence) for item in findings
    ]

    assert keys == sorted(keys)
    assert findings == evaluate_headers("https://example.com", 200, make_headers())
