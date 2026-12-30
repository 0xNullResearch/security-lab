![0xNull Security Lab](assets/banner.svg)

# Security Lab

Small, reproducible security tools and notes from **0xNull**. Built for learning, defensive review, and explicitly authorized labs.

[![Version: 1.0.0](https://img.shields.io/badge/Version-1.0.0-1267ed)](CHANGELOG.md)
[![CI](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml)
[![Tests: 13 passed](https://img.shields.io/badge/Local_tests-13_passed-1267ed)](#development)
[![Coverage: 83% branch](https://img.shields.io/badge/Branch_coverage-83%25-1267ed)](#development)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-050e20?logo=python&logoColor=7fb3ff)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-1267ed)](#contributing-and-license)

## Included

| Path | Contents | Verification |
| :--- | :--- | :--- |
| [`tools/http_headers_audit.py`](tools/http_headers_audit.py) | Passive HTTP security-header and cookie-attribute review | 13 local unit tests plus a real HTTP smoke test |
| [`docs/examples/example-com-report.json`](docs/examples/example-com-report.json) | Real JSON report captured against `https://example.com` on 2026-12-30 | HTTP 200; JSON validated |
| [`docs/lab-report-template.md`](docs/lab-report-template.md) | Scope, evidence, remediation, and retest template | Markdown review |
| [`mobile/README.md`](mobile/README.md) | Isolated Android research environment checklist | Manual, version-dependent |
| [`CHANGELOG.md`](CHANGELOG.md) · [`v1.0.0 notes`](docs/releases/v1.0.0.md) | Release scope, controls, limitations, and verification evidence | Source-reviewed |

The header audit validates every redirect, blocks non-public IP addresses by default, uses certificate validation and timeouts, and never executes response content. `--allow-private` is an explicit override for your own lab.

## Audit pipeline

![HTTP header audit request pipeline and defensive controls](assets/audit-pipeline.svg)

### Control coverage

| Area | Implemented checks |
| :--- | :--- |
| **Target and network safety** | HTTP/HTTPS-only targets, credential rejection, hostname and port validation, DNS resolution, non-public IP blocking, redirect revalidation |
| **Transport** | Standard TLS certificate verification, bounded timeout, maximum five redirects, response body capped at 1024 bytes |
| **Browser security controls** | Content-Security-Policy, `unsafe-eval`, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **Cookies** | `Secure`, `HttpOnly`, and `SameSite` attributes |
| **Information disclosure** | `Server` and `X-Powered-By` observations |
| **Reporting** | Human-readable and JSON output, severity findings, configurable failure threshold |

This is a passive header baseline, not proof that an application is secure or vulnerable.

## Quick start

Requirements: Python 3.11+; no runtime dependencies.

```bash
git clone https://github.com/0xNullResearch/security-lab.git
cd security-lab
python3 tools/http_headers_audit.py https://example.com
```

JSON output and CI-friendly failure threshold:

```bash
python3 tools/http_headers_audit.py https://example.com \
  --json --fail-on medium > report.json
```

Authorized local lab:

```bash
python3 tools/http_headers_audit.py http://127.0.0.1:8000 --allow-private
```

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `--timeout SECONDS` | `10` | Network timeout; maximum `60` |
| `--json` | off | Machine-readable report |
| `--allow-private` | off | Permit loopback/private addresses in your own lab |
| `--fail-on high\|medium\|low` | `never` | Exit `1` when a finding reaches the threshold |

Exit codes: `0` = completed without threshold failure, `1` = threshold reached, `2` = invalid target or transport error.

## Development

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m compileall -q tools tests
python3 -m ruff format --check .
python3 -m ruff check .
python3 -m coverage run -m pytest
python3 -m coverage report
python3 -m pip_audit --requirement requirements-dev.txt
git diff --check
```

Local verification on 2026-12-30: **13 tests passed** on Python 3.12, **83% branch coverage** for `tools` against an enforced **80% minimum**, Ruff lint and format checks passed, and `pip-audit` reported no known vulnerabilities in the pinned development dependencies. A smoke test against `https://example.com` returned HTTP 200 and valid JSON. See [supported versions](SECURITY.md#supported-versions) and the [v1.0.0 release notes](docs/releases/v1.0.0.md).

## Scope and responsible use

Audit only systems you own or have explicit permission to assess. The tool performs ordinary HTTP requests and passive header analysis; it does not exploit vulnerabilities, brute-force endpoints, or replace a full assessment. Read [`SECURITY.md`](SECURITY.md) before reporting a security issue.

## Contributing and license

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Commits follow Conventional Commits. Released under the [MIT License](LICENSE).
