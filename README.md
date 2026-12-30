![0xNull Security Lab](assets/banner.svg)

# Security Lab

Reproducible defensive security tools from **0xNull**. The main product is an SSRF-resistant HTTP security-header and cookie audit with regression detection, batch execution, SARIF 2.1.0, and GitHub Actions integration. Use only on systems you own or have explicit permission to assess.

[![Version: 1.3.0](https://img.shields.io/badge/Version-1.3.0-1267ed)](CHANGELOG.md)
[![CI](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml)
[![Code Scanning](https://github.com/0xNullResearch/security-lab/actions/workflows/code-scanning.yml/badge.svg?branch=main)](https://github.com/0xNullResearch/security-lab/actions/workflows/code-scanning.yml)
[![Tests: 109 passed](https://img.shields.io/badge/Local_tests-109_passed-1267ed)](#development)
[![Coverage: 91% branch](https://img.shields.io/badge/Branch_coverage-91%25-1267ed)](#development)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-050e20?logo=python&logoColor=7fb3ff)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-1267ed)](#contributing-and-license)

## What it solves

A deployment can silently remove HSTS, weaken CSP, or expose an insecure cookie. This tool turns those observations into repeatable local and CI checks, compares exact-target baselines, fails on regressions, and produces reviewable evidence without a heavy scanner or runtime dependencies.

This is a **passive configuration baseline**, not proof that an application is secure or vulnerable.

## Included

| Path | Capability | Verification |
| :--- | :--- | :--- |
| [`tools/http_headers_audit.py`](tools/http_headers_audit.py) | Single-target HTTP header and cookie audit, JSON/SARIF/Markdown output | Unit, CLI, and real HTTP tests |
| [`tools/header_checks.py`](tools/header_checks.py) · [Rule reference](docs/rules.md) | CSP, HSTS, framing, MIME sniffing, cookie prefixes, SameSite, CORS, disclosure checks | Offline semantic fixtures |
| [`tools/findings_baseline.py`](tools/findings_baseline.py) | Target-bound expiring baselines and deterministic finding diffs | Validation, duplicate, atomic-write, regression tests |
| [`tools/batch_audit.py`](tools/batch_audit.py) · [Batch guide](docs/batch-audit.md) | 1–64 targets, bounded concurrency, aggregate JSON, independent SARIF files | Ordered parallel integration and failure tests |
| [`tools/sarif_report.py`](tools/sarif_report.py) | SARIF 2.1.0 with GitHub-compatible fingerprints and safe anchors | Official-schema and fingerprint tests |
| [`action.yml`](action.yml) · [Action guide](docs/code-scanning.md) | Baseline-aware composite Action, Step Summary, optional artifacts and Code Scanning | Composite workflow on push and pull request |
| [`examples/local_demo.py`](examples/local_demo.py) · [Local demo](docs/local-demo.md) | Loopback-only insecure/hardened/cookie routes | Synthetic before/after evidence |
| [`CHANGELOG.md`](CHANGELOG.md) | Versioned changes and compatibility notes | Release review |

## Audit pipeline

![HTTP header audit request pipeline and defensive controls](assets/audit-pipeline.svg)

### Controls and boundaries

| Area | Implemented behavior |
| :--- | :--- |
| **Target safety** | HTTP/HTTPS only, credential rejection, hostname/port validation, DNS resolution, non-public IP blocking, redirect revalidation |
| **Transport** | Standard TLS verification, bounded timeout, at most five redirects, response body capped at 1024 bytes |
| **Browser controls** | CSP directives, HSTS semantics, framing protection, `nosniff`, Referrer-Policy, Permissions-Policy |
| **Cookies** | `Secure`, `HttpOnly`, `SameSite`, `SameSite=None` requirements, `__Host-` and `__Secure-` prefixes |
| **Cross-origin** | Wildcard-origin plus credentials misconfiguration |
| **Reporting** | Text, JSON, SARIF 2.1.0, escaped Markdown, stable fingerprints, optional artifacts |
| **Regression detection** | Exact-target baselines, expiration, new/resolved/changed/unchanged diffs, independent failure thresholds |
| **Batch execution** | Strict schema-v1 configuration, 1–64 targets, 1–8 workers, per-target operational isolation |

See the [complete rule table](docs/rules.md) for severity and false-positive boundaries.

**Network boundary:** DNS/IP checks reduce SSRF exposure but are not a complete anti-SSRF sandbox. DNS validation and the subsequent stdlib socket connection are separate operations. Against a hostile DNS operator, enforce the same public/private network policy through an egress firewall or controlled proxy; do not rely on URL validation alone.

## Quick start

Requirements: Python 3.11+; no runtime dependencies.

Run directly from a checkout:

```bash
git clone https://github.com/0xNullResearch/security-lab.git
cd security-lab
python3 tools/http_headers_audit.py https://example.com
```

Or install the console commands locally:

```bash
python3 -m pip install .
0xnull-headers https://example.com
0xnull-headers-batch --help
```

JSON output and a CI-friendly failure threshold:

```bash
0xnull-headers https://example.com \
  --json --fail-on medium > report.json
```

Authorized local lab:

```bash
0xnull-headers http://127.0.0.1:8000 --allow-private
```

### Baseline and regression detection

Create a baseline, then compare the same exact target during a later authorized review:

```bash
mkdir -p baselines
0xnull-headers https://example.com \
  --save-baseline baselines/example-com.json

0xnull-headers https://example.com \
  --baseline baselines/example-com.json \
  --fail-on-new medium --json > comparison.json
```

After reviewing the diff, refresh the baseline atomically:

```bash
0xnull-headers https://example.com \
  --baseline baselines/example-com.json \
  --save-baseline baselines/example-com.json
```

Baselines expire after 30 days by default, are limited to 1 MiB, and cannot be reused for another target. The `baselines/` directory is ignored by Git. Review baseline contents before sharing them: they contain target URLs and response-header observations, not response bodies.

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `--timeout SECONDS` | `10` | Network timeout; maximum `60` |
| `--json` | off | Machine-readable JSON report |
| `--sarif PATH` | off | Atomically write SARIF 2.1.0 |
| `--sarif-location PATH` | `README.md` | Repository-relative Code Scanning anchor |
| `--summary PATH` | off | Atomically write escaped Markdown |
| `--allow-private` | off | Permit private addresses in your own lab |
| `--fail-on high\|medium\|low` | `never` | Exit `1` for current findings at threshold |
| `--baseline PATH` | off | Load a schema-v1 baseline and include a diff |
| `--save-baseline PATH` | off | Atomically save the current baseline |
| `--baseline-max-age DAYS` | `30` | Reject stale baselines; range `1-365` |
| `--fail-on-new high\|medium\|low` | `never` | Exit `1` for new findings at threshold; requires baseline |

Exit codes: `0` = completed below threshold, `1` = threshold reached, `2` = invalid target, baseline, report, file operation, or transport error.

## Batch audits

The included [`examples/targets.json`](examples/targets.json) points to the local demo. Start that demo on port `8000`, then run:

```bash
mkdir -p reports/sarif
python3 tools/batch_audit.py examples/targets.json \
  --allow-private \
  --jobs 2 \
  --json \
  --sarif-directory reports/sarif \
  --summary reports/summary.md > reports/batch.json
```

Each target gets an independent `reports/sarif/<name>.sarif`; aggregate JSON and Markdown preserve configuration order. See the [batch configuration and failure-semantics guide](docs/batch-audit.md).

## GitHub Action and Code Scanning

The composite Action generates JSON, SARIF, and Markdown, appends an escaped Step Summary, optionally uploads reports as artifacts, optionally sends SARIF to **Security → Code scanning alerts**, and then returns the original audit exit code.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: 0xNullResearch/security-lab@v1.3.0
    with:
      target: https://example.com
      location: README.md
      fail-on: never
      upload-artifacts: true
```

For baseline comparisons, provide persistent `baseline` and `save-baseline` paths through your controlled storage workflow. For pull requests from untrusted forks, use `upload: false`; never enable `pull_request_target` for this integration. Step Summary is a separate publication channel enabled by default: set `summary: false`, `upload: false`, and `upload-artifacts: false` together to disable all report publication. See the [complete Action guide](docs/code-scanning.md) for all inputs, outputs, privacy boundaries, and failure behavior.

## Local demo

Run a synthetic loopback-only baseline and inspect captured evidence:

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
  --summary local-demo.md \
  --sarif-location examples/nginx-headers.conf > local-demo-report.json
```

The hardened route has no high/medium/low findings and retains one informational Server observation. Demo logs go to stderr so JSON stdout remains machine-readable. Follow the [local demo guide](docs/local-demo.md) for remediation and captured artifacts.

## Development

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m compileall -q tools tests
python3 -m ruff format --check .
python3 -m ruff check .
zizmor .github/workflows action.yml
python3 -m coverage run -m pytest
python3 -m coverage report
python3 -m pip_audit --requirement requirements-dev.txt
python3 -m pip wheel --no-deps --no-build-isolation --wheel-dir /tmp/security-lab-wheel .
git diff --check
```

Local verification on 2026-12-30: **109 tests passed** on Python 3.12, **91% branch coverage** for `tools` against an enforced **80% minimum**, Ruff, Zizmor, official-schema validation, and wheel installation checks. CI additionally verifies Python 3.11–3.13 and both installed console entrypoints.

## Scope and responsible use

Audit only systems you own or have explicit permission to assess. The tool performs ordinary HTTP requests and passive header analysis; it does not exploit vulnerabilities, brute-force endpoints, authenticate, crawl, or replace a full assessment. Reports contain URLs and header observations; protect them before upload. Read [`SECURITY.md`](SECURITY.md) before reporting a security issue.

## Contributing and license

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Commits follow Conventional Commits. Released under the [MIT License](LICENSE).
