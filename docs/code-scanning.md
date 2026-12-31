# GitHub Action and Code Scanning

The composite Action runs the single-target audit, generates JSON, SARIF 2.1.0, and escaped Markdown, publishes a GitHub Actions Step Summary, optionally uploads report artifacts and Code Scanning results, and preserves the audit exit code.

Reports contain target URLs and response-header observations, never response bodies. They have three independent publication channels: GitHub Actions Step Summary (`summary`, default `true`), SARIF upload (`upload`, default `true`), and workflow artifacts (`upload-artifacts`, default `false`). Set all three inputs to `false` when report contents must remain only in runner-local files for the job lifetime.

## Trusted default-branch workflow

Audit only a URL you own or have explicit permission to assess:

```yaml
name: HTTP Security Headers

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Audit an authorized target
        uses: 0xNullResearch/security-lab@v1.3.0
        with:
          target: https://example.com
          location: README.md
          fail-on: never
          category: production-headers
          upload-artifacts: true
          artifact-name: production-header-report
```

For an immutable production dependency, replace `@v1.3.0` with the full commit SHA associated with that release. Review the target and report contents before enabling uploads.

## Pull-request validation

Do not use `pull_request_target` to make uploads work for untrusted forks. Generation and Step Summary work with read-only permissions:

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: 0xNullResearch/security-lab@v1.3.0
    with:
      target: https://staging.example.com
      upload: false
      upload-artifacts: false
      fail-on-new: medium
      baseline: baselines/staging.json
```

This example still publishes a Step Summary. Set `summary: false` together with both upload options to disable every report-publication channel. The baseline must already exist and match the exact target. Do not treat an unreviewed baseline restored from an untrusted PR as accepted risk.

## Baseline-aware regression checks

| Input | Purpose |
| :--- | :--- |
| `baseline` | Existing schema-v1 baseline used for new/resolved/changed/unchanged comparison |
| `save-baseline` | Destination for the current baseline after successful report generation |
| `baseline-max-age` | Maximum baseline age, `1-365` days |
| `fail-on-new` | Exit `1` for new findings at `high`, `medium`, or `low` threshold |

Relative paths use the caller workspace. The caller is responsible for persistent, access-controlled baseline storage and for reviewing updates. The Action does not commit baselines, use a hidden cache, or download state from an external service.

`fail-on` evaluates all current findings; `fail-on-new` evaluates only new baseline findings. They can be used together. A requested baseline is updated only after JSON, SARIF, and Markdown generation succeeds.

## Action inputs

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `target` | required | Authorized HTTP(S) target |
| `location` | `README.md` | Repository-relative Code Scanning alert anchor |
| `timeout` | `10` | Network timeout; maximum `60` seconds |
| `fail-on` | `never` | Return exit `1` at the selected current-finding threshold |
| `fail-on-new` | `never` | Return exit `1` at the selected new-finding threshold; requires baseline |
| `baseline` | empty | Existing target-bound baseline path |
| `save-baseline` | empty | Atomically updated baseline path |
| `baseline-max-age` | `30` | Maximum accepted baseline age in days |
| `allow-private` | `false` | Allow loopback/private targets only in an owned lab |
| `upload` | `true` | Upload SARIF after report generation |
| `category` | `0xnull-http-headers` | Distinguish analyses in Code Scanning |
| `summary` | `true` | Append escaped Markdown to GitHub Actions Step Summary |
| `upload-artifacts` | `false` | Upload JSON, SARIF, and Markdown as a workflow artifact |
| `artifact-name` | `0xnull-http-headers` | Artifact name when artifact upload is enabled |
| `retention-days` | `14` | Artifact retention, constrained by the official Action and repository policy |
| `python-version` | `3.12` | Python runtime for the Action |

Boolean inputs accept only `true` or `false`. Inputs reach the shell through environment variables and argument arrays, not shell interpolation.

## Action outputs

| Output | Meaning |
| :--- | :--- |
| `exit_code` | `0` completed, `1` threshold reached, `2` operational error |
| `sarif_file` | Generated SARIF path on the runner |
| `json_file` | Generated JSON path on the runner |
| `summary_file` | Generated Markdown path on the runner |
| `findings_count` | Current finding count; empty after operational errors |
| `new_findings_count` | New baseline finding count, or zero without a comparison |

SARIF, Step Summary, and enabled artifact uploads run for exit codes `0` and `1`. The Action then returns the original audit code, so findings remain available when a threshold fails the job. Operational errors return `2` without uploading incomplete reports.

## Alert anchors and multiple targets

HTTP responses are not source files, but Code Scanning requires a repository location for each result. `location` supplies a repository-relative anchor such as `deploy/nginx.conf`. The SARIF message explicitly distinguishes this anchor from the audited URL.

Absolute paths, parent traversal, Windows paths, and URLs are rejected. For an accessible anchor file of at most 4 MiB, the exporter computes `primaryLocationLineHash` with the same rolling-hash algorithm and UTF-16 code-unit semantics as `github/codeql-action`. If the source is unavailable, unsafe, or oversized, the field is omitted for the official upload Action to backfill.

Use one Action execution per target, normally through a matrix with distinct `category` values. The batch CLI deliberately writes independent `<name>.sarif` files rather than combining multiple URLs into one potentially ambiguous Code Scanning upload.

## Local report generation

```bash
python3 tools/http_headers_audit.py https://example.com \
  --json \
  --sarif report.sarif \
  --summary report.md \
  --sarif-location README.md > report.json
```

Writers reject symlink outputs, use atomic replacement, and bound SARIF to 1 MiB and Markdown to 256 KiB. Empty findings produce valid reports. Markdown escapes untrusted target and header text instead of injecting raw HTML into Step Summary.

## Scope

SARIF and Markdown change reporting, not assessment depth. The audit remains a passive header and cookie-attribute baseline; it does not prove exploitability or application security.
