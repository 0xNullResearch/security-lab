# Detection rules

The audit performs deterministic, passive checks against response headers. It does not execute HTML or JavaScript, crawl the application, authenticate, or prove exploitability. A finding is a configuration observation that requires contextual review.

| Rule | Default severity | Trigger |
| :--- | :--- | :--- |
| `content_security_policy` | medium | No `Content-Security-Policy` header |
| `csp_unsafe_eval` | medium | `script-src` or fallback `default-src` contains `unsafe-eval` |
| `csp_unsafe_inline` | low | Effective element or attribute script policy contains `unsafe-inline` without a valid nonce, hash, or `strict-dynamic` |
| `csp_base_uri` | low | No policy contains `base-uri` |
| `csp_object_src` | low | No policy contains `object-src` or fallback `default-src` |
| `clickjacking_protection` | low | Neither CSP `frame-ancestors` nor `X-Frame-Options` is present |
| `strict_transport_security` | medium | HTTPS response has no HSTS header |
| `hsts_invalid` | medium | HSTS does not contain exactly one numeric `max-age` |
| `hsts_disabled` | medium | HSTS contains `max-age=0` |
| `hsts_max_age` | low | HSTS `max-age` is below 31,536,000 seconds |
| `x_content_type_options` | low | `X-Content-Type-Options` is absent |
| `x_content_type_options_invalid` | low | `X-Content-Type-Options` is not `nosniff` |
| `x_frame_options_invalid` | low | `X-Frame-Options` is neither `DENY` nor `SAMEORIGIN` |
| `referrer_policy` | low | `Referrer-Policy` is absent |
| `permissions_policy` | low | `Permissions-Policy` is absent |
| `cookie_parse` | info | A `Set-Cookie` header cannot be parsed into a cookie |
| `cookie_secure` | medium | HTTPS cookie lacks `Secure` |
| `cookie_httponly` | low | Cookie lacks `HttpOnly`; JavaScript-accessible cookies may be intentional |
| `cookie_samesite` | low | `SameSite` is absent or is not `Lax`, `Strict`, or `None` |
| `cookie_samesite_none_secure` | medium | `SameSite=None` is used without `Secure` |
| `cookie_host_prefix` | medium | `__Host-` cookie lacks `Secure`, uses another Path, or sets Domain |
| `cookie_secure_prefix` | medium | `__Secure-` cookie lacks `Secure` |
| `cors_wildcard_credentials` | medium | Wildcard CORS origin is combined with `Access-Control-Allow-Credentials: true` |
| `technology_disclosure` | info | `Server` or `X-Powered-By` is present |

## Severity and failure behavior

`--fail-on` evaluates every current finding. `--fail-on-new` evaluates only the `new` section of an exact-target baseline comparison. The `info` severity is reported but cannot be selected as a failure threshold.

| Option | Behavior |
| :--- | :--- |
| `--fail-on high` | Exit `1` for high findings |
| `--fail-on medium` | Exit `1` for high or medium findings |
| `--fail-on low` | Exit `1` for high, medium, or low findings |
| `--fail-on-new THRESHOLD` | Apply the same thresholds only to new baseline findings |
| Exit `2` | Invalid input, baseline, output, or transport; not a security finding |

A low-severity finding is not automatically a vulnerability. For example, a public embeddable page may intentionally omit framing restrictions, and a cookie may intentionally require JavaScript access. Record and review such decisions rather than blindly changing application behavior.

Discover identifiers and remediation offline:

```bash
0xnull-headers-policy list-rules
0xnull-headers-policy explain content_security_policy
```

A schema-v1 policy can temporarily suppress a rule or override its severity globally or for one exact target. Every override requires a rationale and future expiration date. Policies apply before baselines and failure thresholds; see [Expiring audit policies](policies.md).

## Multiple policies and headers

Every CSP header is parsed, including comma-separated policy lists. Duplicate directives preserve their first occurrence. `script-src-elem` and `script-src-attr` use their own values before falling back to `script-src` and then `default-src`; `unsafe-eval` uses the `script-src`/`default-src` fallback. Defense-in-depth checks for `base-uri`, `object-src`, and `frame-ancestors` consider the complete policy set. Multiple `Set-Cookie` headers are evaluated independently. HSTS parsing accepts quoted numeric values and permitted whitespace around `=`, then applies bounded ASCII-digit validation. Response bodies are capped and never included in findings or reports.
