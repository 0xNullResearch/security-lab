![0xNull Security Lab](assets/banner.svg)

# Security Lab

Reproducible defensive security tools from **0xNull**. The main product is an SSRF-resistant HTTP security-header and cookie audit with DNS-pinned connections, expiring policies, regression detection, batch execution, SARIF 2.1.0, and GitHub Actions integration. Use only on systems you own or have explicit permission to assess.

[![Version: 1.4.0](https://img.shields.io/badge/Version-1.4.0-1267ed)](CHANGELOG.md)
[![CI](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0xNullResearch/security-lab/actions/workflows/ci.yml)
[![Code Scanning](https://github.com/0xNullResearch/security-lab/actions/workflows/code-scanning.yml/badge.svg?branch=main)](https://github.com/0xNullResearch/security-lab/actions/workflows/code-scanning.yml)
[![Tests: 131 passed](https://img.shields.io/badge/Local_tests-131_passed-1267ed)](#development)
[![Coverage: 89% branch](https://img.shields.io/badge/Branch_coverage-89%25-1267ed)](#development)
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
| [`tools/policy.py`](tools/policy.py) · [Policy guide](docs/policies.md) | Expiring global/exact-target suppressions and severity overrides; offline rule discovery | Schema, precedence, expiration, CLI, and integration tests |
| [`tools/validated_transport.py`](tools/validated_transport.py) | Connect-time DNS/IP validation, direct-only sockets, original Host/SNI preservation | Rebinding, proxy-bypass, TLS, and Host regression tests |
| [`tools/sarif_report.py`](tools/sarif_report.py) | SARIF 2.1.0 with GitHub-compatible fingerprints and safe anchors | Official-schema and fingerprint tests |
| [`action.yml`](action.yml) · [Action guide](docs/code-scanning.md) | Single/batch composite Action, policies, Step Summary, artifacts, optional Code Scanning | Composite workflow on push and pull request |
| [`examples/local_demo.py`](examples/local_demo.py) · [Local demo](docs/local-demo.md) | Loopback-only insecure/hardened/cookie routes | Real captured before/after terminal evidence |
| [`docs/comparison.md`](docs/comparison.md) | Narrow, sourced comparison with MDN Observatory and SecurityHeaders | Official-source review |
| [`CHANGELOG.md`](CHANGELOG.md) · [Release process](docs/release-process.md) | Versioned changes, compatibility notes, wheel/sdist/SBOM/provenance process | Release review |

## Audit pipeline

![HTTP header audit request pipeline and defensive controls](assets/audit-pipeline.svg)

### Controls and boundaries

| Area | Implemented behavior |
| :--- | :--- |
| **Target safety** | HTTP/HTTPS only, credential rejection, hostname/port validation, non-public IP blocking, redirect revalidation |
| **Transport** | DNS resolution and IP validation repeated at connect time; sockets connect only to validated addresses; standard TLS verification with original SNI/hostname; original HTTP Host preserved |
| **Network policy** | Direct connections only; environment HTTP(S) proxies are ignored; bounded timeout, at most five redirects, response body capped at 1024 bytes |
| **Browser controls** | CSP directives, HSTS semantics, framing protection, `nosniff`, Referrer-Policy, Permissions-Policy |
| **Cookies** | `Secure`, `HttpOnly`, `SameSite`, `SameSite=None` requirements, `__Host-` and `__Secure-` prefixes |
| **Cross-origin** | Wildcard-origin plus credentials misconfiguration |
| **Reporting** | Text, JSON, SARIF 2.1.0, escaped Markdown, stable fingerprints, optional artifacts |
| **Regression detection** | Exact-target baselines, expiration, new/resolved/changed/unchanged diffs, independent failure thresholds |
| **Batch execution** | Strict schema-v1 configuration, 1–64 targets, 1–8 workers, per-target operational isolation |
| **Policy controls** | Expiring suppressions and severity overrides with mandatory rationale, exact-target exceptions, offline validation, `list-rules`, and `explain` |

See the [complete rule table](docs/rules.md) for severity and false-positive boundaries, and the [tool comparison](docs/comparison.md) for scope against broader hosted scanners.

**Network boundary:** connect-time DNS pinning closes the gap between preliminary URL validation and the actual stdlib socket connection. Every resolved address is revalidated, and only those validated sockaddrs are used. Environment proxies are deliberately ignored because a proxy would bypass that guarantee. This remains a process-level defense, not a complete anti-SSRF sandbox: use an egress firewall for defense in depth. `--allow-private` disables the public-IP restriction for the entire run and belongs only in an owned lab.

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
0xnull-headers-policy list-rules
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
| `--allow-private` | off | Permit private addresses in your own lab; direct connections only |
| `--policy PATH` | off | Load a schema-v1 expiring policy before network access |
| `--fail-on high\|medium\|low` | `never` | Exit `1` for current findings at threshold |
| `--baseline PATH` | off | Load a schema-v1 baseline and include a diff |
| `--save-baseline PATH` | off | Atomically save the current baseline |
| `--baseline-max-age DAYS` | `30` | Reject stale baselines; range `1-365` |
| `--fail-on-new high\|medium\|low` | `never` | Exit `1` for new findings at threshold; requires baseline |

Exit codes: `0` = completed below threshold, `1` = threshold reached, `2` = invalid target, baseline, policy, report, file operation, or transport error.

## Expiring policies

Use a reviewed policy to suppress an intentional observation or tighten its severity. Every override requires `reason` and a future `expires` date; exact-target entries replace global entries for the same rule.

```bash
0xnull-headers-policy validate examples/policy.json \
  --targets examples/targets.json
0xnull-headers-policy explain content_security_policy

0xnull-headers https://example.com \
  --policy policy.json \
  --fail-on medium --json > report.json
```

Suppression and severity changes occur before baseline comparison and threshold evaluation. JSON, text, and Markdown reports show actual policy effects. Wildcards are not supported, and expired policies stop execution before network access. See the [policy schema and precedence guide](docs/policies.md).

## Batch audits

The included [`examples/targets.json`](examples/targets.json) points to the local demo. Start that demo on port `8000`, then run:

```bash
mkdir -p reports/sarif
python3 tools/batch_audit.py examples/targets.json \
  --policy examples/policy.json \
  --allow-private \
  --jobs 2 \
  --json \
  --sarif-directory reports/sarif \
  --summary reports/summary.md > reports/batch.json
```

Each target gets an independent `reports/sarif/<name>.sarif`; aggregate JSON and Markdown preserve configuration order. See the [batch configuration and failure-semantics guide](docs/batch-audit.md).

## GitHub Action and Code Scanning

The composite Action supports mutually exclusive single-target and batch modes. It generates JSON, SARIF, and Markdown, appends an escaped Step Summary, optionally uploads reports as artifacts, and then returns the original audit exit code. Code Scanning upload is restricted to single-target mode; batch SARIF remains available as independent artifacts.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: 0xNullResearch/security-lab@v1.4.0
    with:
      target: https://example.com
      location: README.md
      fail-on: never
      upload-artifacts: true
```

For baseline comparisons, provide persistent `baseline` and `save-baseline` paths through your controlled storage workflow. For pull requests from untrusted forks, use `upload: false`; never enable `pull_request_target` for this integration. Step Summary is a separate publication channel enabled by default: set `summary: false`, `upload: false`, and `upload-artifacts: false` together to disable all report publication. See the [complete Action guide](docs/code-scanning.md), [batch workflow example](examples/workflows/batch-audit.yml), and [Code Scanning matrix example](examples/workflows/code-scanning-matrix.yml).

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

The hardened route has no high/medium/low findings and retains one informational Server observation. The shipped expiring policy suppresses that observation and raises missing CSP to `high` only for the exact insecure demo URL. Demo logs go to stderr so JSON stdout remains machine-readable. Follow the [local demo guide](docs/local-demo.md) and inspect the [real terminal transcript](docs/examples/local-demo-terminal.txt), policy report, batch report, SARIF, and Markdown evidence.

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
python3 -m build --no-isolation
python3 tools/policy_cli.py validate examples/policy.json --targets examples/targets.json
git diff --check
```

Local verification on 2026-12-31: **131 tests passed** on Python 3.12, **89% branch coverage** for `tools` against an enforced **80% minimum**, Ruff, Zizmor, official-schema validation, wheel/sdist builds, isolated installation, CycloneDX SBOM, and SHA-256 checks. CI additionally verifies Python 3.11–3.13 and all three installed console entrypoints. See [release engineering](docs/release-process.md) for the manual provenance and immutable-release gate.

## Scope and responsible use

Audit only systems you own or have explicit permission to assess. The tool performs ordinary HTTP requests and passive header analysis; it does not exploit vulnerabilities, brute-force endpoints, authenticate, crawl, or replace a full assessment. Reports contain URLs and header observations; protect them before upload. Read [`SECURITY.md`](SECURITY.md) before reporting a security issue.

## Contributing and license

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Commits follow Conventional Commits. Released under the [MIT License](LICENSE).
