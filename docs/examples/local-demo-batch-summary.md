## HTTP security-header batch audit

| Targets | Completed | Operational errors | Findings | New | Resolved |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 2 | 0 | 5 | 0 | 0 |

> Passive response-header review only. No vulnerability is proven or excluded.

### local-insecure

- **Target:** `http://127.0.0.1:8000/insecure`
- **State:** `completed`
- **Final URL:** `http://127.0.0.1:8000/insecure`
- **HTTP status:** `200`
- **Policy:** `1` suppressed, `1` severity overrides

| Severity | Rule | Finding | Evidence | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| high | `content_security_policy` | Missing Content-Security-Policy | The Content-Security-Policy header is absent | Define a restrictive CSP; start in report-only mode and remove unsafe sources |
| low | `clickjacking_protection` | No explicit clickjacking protection | Neither CSP frame-ancestors nor X-Frame-Options is present | Add frame-ancestors or X-Frame-Options if the page must not be framed |
| low | `permissions_policy` | Missing Permissions-Policy | The Permissions-Policy header is absent | Disable unused browser capabilities with an explicit Permissions-Policy |
| low | `referrer_policy` | Missing Referrer-Policy | The Referrer-Policy header is absent | Set an explicit policy such as strict-origin-when-cross-origin |
| low | `x_content_type_options` | Missing X-Content-Type-Options | The X-Content-Type-Options header is absent | Set X-Content-Type-Options: nosniff |

### local-secure

- **Target:** `http://127.0.0.1:8000/secure`
- **State:** `completed`
- **Final URL:** `http://127.0.0.1:8000/secure`
- **HTTP status:** `200`
- **Policy:** `1` suppressed, `0` severity overrides

No findings from this baseline.
