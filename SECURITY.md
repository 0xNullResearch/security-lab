# Security Policy

## Supported versions

| Version | Status |
| :--- | :--- |
| `1.4.x` | Supported with security and defect fixes |
| `1.3.x` | Superseded; security fixes only |
| `1.2.x` | Unsupported |
| `1.1.x` | Unsupported |
| `1.0.x` | Unsupported |
| `< 1.0` | Unsupported |

The latest commit on `main` contains development changes and is not a stable release substitute. Python 3.11–3.13 are the target runtime versions; local v1.4.0 verification was performed on Python 3.12.

## Reporting a vulnerability

Use GitHub **Security → Report a vulnerability** for a private report. Include:

- affected path and commit SHA;
- impact and realistic preconditions;
- minimal reproduction using synthetic data;
- a proposed fix, if available.

Do not include credentials, private tokens, real user data, or third-party targets. Do not test against systems without explicit authorization.

## Scope

This repository contains defensive learning tools. A finding in the header audit is a configuration observation, not proof of exploitability. Conversely, a clean result does not establish that the target is secure.

DNS/IP validation is repeated during the actual connection, and sockets connect only to validated resolved addresses. TLS retains the original hostname for SNI and certificate verification; HTTP retains the original Host. Environment proxies are ignored because they would bypass direct-address validation. These controls reduce SSRF and DNS-rebinding exposure but are not a complete sandbox: enforce egress restrictions outside the process as defense in depth. `--allow-private` deliberately permits non-public addresses and must be limited to an owned lab. Artifact, baseline, policy, and report contents require the same care as target URLs and response headers.
