# GitHub Code Scanning integration

The audit exports one SARIF 2.1.0 run with rule metadata, severity levels, repository-relative alert anchors, baseline summaries when present, and deterministic `partialFingerprints`. JSON and SARIF are generated locally; only the explicit upload step sends SARIF to GitHub.

## Add the Action to a repository

Audit only a URL you own or have explicit permission to assess. The following trusted-main workflow uploads results to **Security → Code scanning alerts**:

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
        uses: 0xNullResearch/security-lab@v1.2.1
        with:
          target: https://example.com
          location: README.md
          fail-on: never
          category: production-headers
```

For an immutable production dependency, replace `@v1.2.1` with the full commit SHA shown in that release. Review the target and finding evidence before upload: reports contain URLs and response-header observations, never response bodies.

## Alert anchors

HTTP responses are not source files, but Code Scanning requires a repository location for each result. `location` supplies a repository-relative anchor such as `deploy/nginx.conf`, `README.md`, or another reviewed configuration file. The SARIF location message explicitly distinguishes this anchor from the audited URL.

Absolute paths, parent traversal, Windows paths, and URLs are rejected as locations. Anchors do not claim that the repository file caused the HTTP finding.

For an accessible anchor file of at most 4 MiB, the exporter computes `primaryLocationLineHash` with the same rolling-hash algorithm and UTF-16 code-unit semantics as `github/codeql-action`. If the source is missing, unreadable, oversized, contains a symlink loop, or resolves outside the repository root, the field is omitted and the official `upload-sarif` Action can populate it from the checked-out source. GitHub ignores other custom `partialFingerprints` keys.

## Action inputs

| Input | Default | Purpose |
| :--- | :--- | :--- |
| `target` | required | Authorized HTTP(S) target |
| `location` | `README.md` | Repository-relative Code Scanning alert anchor |
| `timeout` | `10` | Network timeout; maximum `60` seconds |
| `fail-on` | `never` | Return exit `1` at the selected severity threshold |
| `allow-private` | `false` | Allow loopback/private targets only in an owned lab |
| `upload` | `true` | Upload SARIF after report generation |
| `category` | `0xnull-http-headers` | Distinguish analyses in Code Scanning |
| `python-version` | `3.12` | Python runtime for the Action |

## Action outputs

| Output | Meaning |
| :--- | :--- |
| `exit_code` | `0` completed, `1` threshold reached, `2` operational error |
| `sarif_file` | Generated SARIF path on the runner |
| `json_file` | Generated JSON path on the runner |

The Action uploads SARIF for exit codes `0` and `1`, then returns the original audit code. Findings therefore reach Code Scanning even when a severity threshold fails the job. Operational errors return `2` without attempting an upload.

## Pull requests and fork safety

Do not use `pull_request_target` to make uploads work for untrusted forks. For pull-request validation, set `upload: false` and grant only `contents: read`. Use a separate trusted `push` workflow on the default branch for the actual Code Scanning upload.

## Local SARIF generation

```bash
python3 tools/http_headers_audit.py https://example.com \
  --json \
  --sarif report.sarif \
  --sarif-location README.md > report.json
```

The writer rejects symlink outputs, writes atomically, and limits the report to 1 MiB. Empty findings produce a valid run with empty `rules` and `results` arrays.

## Scope

SARIF changes the reporting format, not the assessment depth. The audit remains a passive header and cookie-attribute baseline; it does not prove exploitability or application security.
