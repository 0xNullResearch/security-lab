# Security Policy

## Supported versions

| Version | Status |
| :--- | :--- |
| `1.3.x` | Supported with security and defect fixes |
| `1.2.x` | Superseded; security fixes only |
| `1.1.x` | Unsupported |
| `1.0.x` | Unsupported |
| `< 1.0` | Unsupported |

The latest commit on `main` contains development changes and is not a stable release substitute. Python 3.11–3.13 are the target runtime versions; local v1.3.0 verification was performed on Python 3.12.

## Reporting a vulnerability

Use GitHub **Security → Report a vulnerability** for a private report. Include:

- affected path and commit SHA;
- impact and realistic preconditions;
- minimal reproduction using synthetic data;
- a proposed fix, if available.

Do not include credentials, private tokens, real user data, or third-party targets. Do not test against systems without explicit authorization.

## Scope

This repository contains defensive learning tools. A finding in the header audit is a configuration observation, not proof of exploitability. Conversely, a clean result does not establish that the target is secure.

DNS/IP validation and redirect revalidation reduce SSRF exposure but do not eliminate DNS-rebinding risk in the stdlib networking flow. For hostile-DNS environments, enforce egress restrictions outside the process. Artifact and baseline contents require the same care as target URLs and response headers.
