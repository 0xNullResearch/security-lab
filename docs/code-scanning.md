# GitHub Action and Code Scanning

The composite Action runs either one target or a schema-v1 batch, generates JSON and escaped Markdown, publishes a GitHub Actions Step Summary, optionally uploads report artifacts, and preserves the audit exit code. Single-target mode also generates one SARIF 2.1.0 document and can upload it to Code Scanning. Batch mode writes independent per-target SARIF files to its artifact directory and requires `upload: false`.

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
        uses: 0xNullResearch/security-lab@v1.4.0
        with:
          target: https://example.com
          location: README.md
          fail-on: never
          category: production-headers
          upload-artifacts: true
          artifact-name: production-header-report
```

For an immutable production dependency, replace `@v1.4.0` with the full commit SHA associated with that release. Review the target and report contents before enabling uploads.

## Pull-request validation

Do not use `pull_request_target` to make uploads work for untrusted forks. Generation and Step Summary work with read-only permissions:

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: 0xNullResearch/security-lab@v1.4.0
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
| `target` | empty | Authorized HTTP(S) target for single mode; mutually exclusive with `targets` |
| `targets` | empty | Schema-v1 batch configuration path; mutually exclusive with `target` |
| `jobs` | `2` | Concurrent batch targets, `1-8` |
| `policy` | empty | Schema-v1 expiring policy path for either mode |
| `location` | `README.md` | Single-target repository-relative Code Scanning alert anchor; batch uses per-target `location` |
| `timeout` | `10` | Network timeout; maximum `60` seconds |
| `fail-on` | `never` | Return exit `1` at the selected current-finding threshold |
| `fail-on-new` | `never` | Return exit `1` at the selected new-finding threshold; requires baseline |
| `baseline` | empty | Existing target-bound baseline path |
| `save-baseline` | empty | Atomically updated baseline path |
| `baseline-max-age` | `30` | Maximum accepted baseline age in days |
| `allow-private` | `false` | Allow loopback/private targets only in an owned lab |
| `upload` | `true` | Upload single-target SARIF after report generation; must be `false` in batch mode |
| `category` | `0xnull-http-headers` | Distinguish analyses in Code Scanning |
| `summary` | `true` | Append escaped Markdown to GitHub Actions Step Summary |
| `upload-artifacts` | `false` | Upload JSON, SARIF, and Markdown as a workflow artifact |
| `artifact-name` | `0xnull-http-headers` | Artifact name when artifact upload is enabled |
| `retention-days` | `14` | Artifact retention, constrained by the official Action and repository policy |
| `python-version` | `3.12` | Python runtime for the Action |

Set exactly one of `target` and `targets`. Boolean inputs accept only `true` or `false`. Inputs reach the shell through environment variables and argument arrays, not shell interpolation. In batch mode, configure baselines inside the targets document rather than through the single-target `baseline` and `save-baseline` inputs.

## Action outputs

| Output | Meaning |
| :--- | :--- |
| `exit_code` | `0` completed, `1` threshold reached, `2` operational error |
| `mode` | `single` or `batch` |
| `sarif_file` | Generated single-target SARIF path on the runner |
| `sarif_directory` | Batch directory containing independent completed-target SARIF files |
| `json_file` | Generated JSON path on the runner |
| `summary_file` | Generated Markdown path on the runner |
| `findings_count` | Current findings after policy effects; aggregate count in batch mode |
| `new_findings_count` | New baseline finding count, or zero without a comparison |
| `resolved_findings_count` | Resolved baseline finding count, or zero without comparisons |
| `completed_count` | Completed targets: `1` for a valid single report |
| `failed_count` | Targets with operational errors |

Step Summary and enabled artifact uploads run whenever a valid JSON report exists, including threshold exit `1`. A batch with per-target operational errors returns `2` but still publishes its aggregate JSON, Summary, artifacts, and successful target SARIF files. A single-target configuration or transport error returns `2` without publishing an incomplete report. Code Scanning upload runs only in single-target mode.

## Batch Action

The complete consumer example is [`examples/workflows/batch-audit.yml`](../examples/workflows/batch-audit.yml). It starts and stops the owned loopback demo required by the shipped targets; replace that lifecycle and the target/policy pair for real environments, and do not enable `allow-private` outside an owned lab:

```yaml
- name: Audit configured targets
  id: audit
  continue-on-error: true
  uses: 0xNullResearch/security-lab@v1.4.0
  with:
    targets: examples/targets.json
    policy: examples/policy.json
    jobs: 4
    allow-private: true
    upload: false
    summary: true
    upload-artifacts: true
    artifact-name: http-header-regression-reports
```

Read `steps.audit.outputs.exit_code`, `completed_count`, and `failed_count` in a following step when the job must preserve reports while enforcing its own failure policy. `continue-on-error` affects workflow control flow; it does not change the audit output or exit-code contract.

## Alert anchors and multiple targets

HTTP responses are not source files, but Code Scanning requires a repository location for each result. `location` supplies a repository-relative anchor such as `deploy/nginx.conf`. The SARIF message explicitly distinguishes this anchor from the audited URL.

Absolute paths, parent traversal, Windows paths, and URLs are rejected. For an accessible anchor file of at most 4 MiB, the exporter computes `primaryLocationLineHash` with the same rolling-hash algorithm and UTF-16 code-unit semantics as `github/codeql-action`. If the source is unavailable, unsafe, or oversized, the field is omitted for the official upload Action to backfill.

For Code Scanning, use one Action execution per target, normally through the [single-target matrix example](../examples/workflows/code-scanning-matrix.yml) with distinct `category` values. Batch mode deliberately writes independent `<name>.sarif` artifacts rather than combining multiple URLs into one potentially ambiguous Code Scanning upload.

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
