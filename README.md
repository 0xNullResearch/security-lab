![0xNull Security Lab](assets/banner.svg)

# Security Lab

Small, reproducible security tools and notes from **0xNull**. Built for learning, defensive review, and explicitly authorized labs.

[![Version: 1.2.1](https://img.shields.io/badge/Version-1.2.1-1267ed)](CHANGELOG.md)
[![CI](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml)
[![Code Scanning](https://github.com/0xNullResearch/security-lab/actions/workflows/code-scanning.yml/badge.svg?branch=main)](https://github.com/0xNullResearch/security-lab/actions/workflows/code-scanning.yml)
[![Tests: 47 passed](https://img.shields.io/badge/Local_tests-47_passed-1267ed)](#development)
[![Coverage: 88% branch](https://img.shields.io/badge/Branch_coverage-88%25-1267ed)](#development)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-050e20?logo=python&logoColor=7fb3ff)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-1267ed)](#contributing-and-license)

## Included

| Path | Contents | Verification |
| :--- | :--- | :--- |
| [`tools/http_headers_audit.py`](tools/http_headers_audit.py) | Passive HTTP security-header and cookie-attribute review | Unit and CLI integration tests plus a real HTTP smoke test |
| [`tools/findings_baseline.py`](tools/findings_baseline.py) | Target-bound, expiring baselines and deterministic finding diffs | Validation, duplicate, atomic-write, and regression tests |
| [`tools/sarif_report.py`](tools/sarif_report.py) | SARIF 2.1.0 export with stable fingerprints and safe alert anchors | Official-schema, fingerprint, symlink, and oversized-write tests |
| [`action.yml`](action.yml) · [Code Scanning guide](docs/code-scanning.md) | Composite Action with JSON/SARIF output and trusted-main upload | Composite workflow on every push and pull request |
| [`examples/local_demo.py`](examples/local_demo.py) · [Local demo](docs/local-demo.md) | Loopback-only insecure/hardened routes and real reports | Five insecure findings; hardened route has no high/medium/low findings |
| [`docs/examples/example-com-report.json`](docs/examples/example-com-report.json) | Real JSON report captured against `https://example.com` on 2026-12-30 | HTTP 200; JSON validated |
| [`docs/lab-report-template.md`](docs/lab-report-template.md) | Scope, evidence, remediation, and retest template | Markdown review |
| [`mobile/README.md`](mobile/README.md) | Isolated Android research environment checklist | Manual, version-dependent |
| [`CHANGELOG.md`](CHANGELOG.md) · [`v1.2.1 notes`](docs/releases/v1.2.1.md) | Release scope, controls, limitations, and verification evidence | 47 tests; 88% branch coverage |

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
| **Reporting** | Human-readable, JSON, and SARIF 2.1.0 output, severity findings, deterministic fingerprints, configurable failure threshold |
| **Regression detection** | Target-bound baselines, expiration, atomic writes, new/resolved/changed/unchanged diffs, new-finding failure threshold |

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

### Baseline and regression detection

Create a local baseline, then compare the same exact target during a later authorized review:

```bash
mkdir -p baselines
python3 tools/http_headers_audit.py https://example.com \
  --save-baseline baselines/example-com.json

python3 tools/http_headers_audit.py https://example.com \
  --baseline baselines/example-com.json \
  --fail-on-new medium --json > comparison.json
```

After reviewing the diff, refresh the baseline atomically:

```bash
python3 tools/http_headers_audit.py https://example.com \
  --baseline baselines/example-com.json \
  --save-baseline baselines/example-com.json
```

Baselines expire after 30 days by default, are limited to 1 MiB, and cannot be reused for another target. The `baselines/` directory is ignored by Git. Review baseline contents before sharing them: they contain target URLs and response-header observations, not response bodies.

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `--timeout SECONDS` | `10` | Network timeout; maximum `60` |
| `--json` | off | Machine-readable JSON report |
| `--sarif PATH` | off | Atomically write a SARIF 2.1.0 report |
| `--sarif-location PATH` | `README.md` | Repository-relative Code Scanning alert anchor |
| `--allow-private` | off | Permit loopback/private addresses in your own lab |
| `--fail-on high\|medium\|low` | `never` | Exit `1` when any current finding reaches the threshold |
| `--baseline PATH` | off | Load a schema v1 baseline and include a finding diff |
| `--save-baseline PATH` | off | Atomically save the current result as a schema v1 baseline |
| `--baseline-max-age DAYS` | `30` | Reject baselines older than this interval; range `1-365` |
| `--fail-on-new high\|medium\|low` | `never` | Exit `1` when a new finding reaches the threshold; requires `--baseline` |

Exit codes: `0` = completed without threshold failure, `1` = threshold reached, `2` = invalid target, baseline, SARIF, file operation, or transport error.

## GitHub Action and Code Scanning

The composite Action generates JSON and SARIF, optionally uploads findings to **Security → Code scanning alerts**, and then returns the original audit exit code. Use it on a trusted default-branch workflow:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: 0xNullResearch/security-lab@v1.2.1
    with:
      target: https://example.com
      location: README.md
      fail-on: never
```

`location` is a repository-relative alert anchor, not a claim that the file caused the HTTP finding. For pull requests from untrusted forks, use `upload: false`; never enable `pull_request_target` for this integration. See the [complete Code Scanning guide](docs/code-scanning.md) for inputs, outputs, immutability, and failure behavior.

## Local demo

Run a synthetic loopback-only baseline and inspect the captured evidence:

```bash
rm -f /tmp/0xnull-demo-url
python3 examples/local_demo.py --port 8000 --ready-file /tmp/0xnull-demo-url &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT
for _ in {1..50}; do
  [[ -s /tmp/0xnull-demo-url ]] && break
  sleep 0.1
done
[[ -s /tmp/0xnull-demo-url ]] || { echo "Demo did not start"; exit 1; }

python3 tools/http_headers_audit.py http://127.0.0.1:8000/insecure \
  --allow-private --json \
  --sarif local-demo.sarif \
  --sarif-location examples/nginx-headers.conf > local-demo-report.json
```

The real [insecure report](docs/examples/local-demo-report.json) has five findings. The [hardened report](docs/examples/local-demo-secure-report.json) has no high/medium/low findings and retains one informational Server observation. Follow the [local demo guide](docs/local-demo.md) for remediation, expected output, and the actual [SARIF artifact](docs/examples/local-demo.sarif).

## Development

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m compileall -q tools tests
python3 -m ruff format --check .
python3 -m ruff check .
python3 -m zizmor .github/workflows action.yml
python3 -m coverage run -m pytest
python3 -m coverage report
python3 -m pip_audit --requirement requirements-dev.txt
git diff --check
```

Local verification on 2026-12-30: **47 tests passed** on Python 3.12, **88% branch coverage** for `tools` against an enforced **80% minimum**, and Ruff lint, format, and Zizmor GitHub Actions security checks passed. Official-schema validation and demo evidence are recorded in the [v1.2.1 release notes](docs/releases/v1.2.1.md). See [supported versions](SECURITY.md#supported-versions).

## Scope and responsible use

Audit only systems you own or have explicit permission to assess. The tool performs ordinary HTTP requests and passive header analysis; it does not exploit vulnerabilities, brute-force endpoints, or replace a full assessment. Read [`SECURITY.md`](SECURITY.md) before reporting a security issue.

## Contributing and license

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Commits follow Conventional Commits. Released under the [MIT License](LICENSE).
