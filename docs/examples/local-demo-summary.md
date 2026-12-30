## HTTP security-header audit

- **Target:** `http://127.0.0.1:8000/insecure`
- **Final URL:** `http://127.0.0.1:8000/insecure`
- **HTTP status:** `200`
- **Findings:** `6`

> Passive response-header review only. No vulnerability is proven or excluded.

| State | Severity | Rule | Finding | Evidence | Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| current | medium | `content_security_policy` | Missing Content-Security-Policy | The Content-Security-Policy header is absent | Define a restrictive CSP; start in report-only mode and remove unsafe sources |
| current | low | `clickjacking_protection` | No explicit clickjacking protection | Neither CSP frame-ancestors nor X-Frame-Options is present | Add frame-ancestors or X-Frame-Options if the page must not be framed |
| current | low | `permissions_policy` | Missing Permissions-Policy | The Permissions-Policy header is absent | Disable unused browser capabilities with an explicit Permissions-Policy |
| current | low | `referrer_policy` | Missing Referrer-Policy | The Referrer-Policy header is absent | Set an explicit policy such as strict-origin-when-cross-origin |
| current | low | `x_content_type_options` | Missing X-Content-Type-Options | The X-Content-Type-Options header is absent | Set X-Content-Type-Options: nosniff |
| current | info | `technology_disclosure` | Server is exposed | Server: 0xNullLocalDemo/1.0  | Remove unnecessary product and version details where practical |
