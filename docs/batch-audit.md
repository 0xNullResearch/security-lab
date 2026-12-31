# Batch audits

`0xnull-headers-batch` audits 1–64 explicitly authorized targets with bounded concurrency. It preserves configuration order in aggregate JSON and writes an independent SARIF document for each completed target.

Separate SARIF files prevent findings for different URLs from sharing the same repository anchor and alert identity in one aggregate upload. For GitHub Code Scanning, use a matrix of the single-target Action with a distinct category for each environment.

## Configuration

```json
{
  "schema_version": 1,
  "targets": [
    {
      "name": "staging",
      "url": "https://staging.example.com",
      "timeout": 10,
      "location": "deploy/staging.conf",
      "baseline": "baselines/staging.json",
      "save_baseline": "baselines/staging.json"
    },
    {
      "name": "production",
      "url": "https://example.com",
      "location": "deploy/production.conf"
    }
  ]
}
```

| Field | Required | Meaning |
| :--- | :--- | :--- |
| `name` | yes | Unique 1–64 character report identifier: letters, digits, dot, underscore, hyphen |
| `url` | yes | Authorized HTTP(S) target, at most 2048 characters |
| `timeout` | no | Per-target timeout greater than 0 and at most 60 seconds; default `10` |
| `location` | no | Repository-relative SARIF anchor; default `README.md` |
| `baseline` | no | Existing target-bound baseline path |
| `save_baseline` | no | Atomically updated baseline path |

Relative baseline paths are resolved from the configuration directory, not the process working directory. Unknown top-level or target fields are rejected. Configuration reads are limited to 1 MiB and symbolic-link configuration files are not accepted.

Review configuration changes before running them in CI. `--allow-private` applies to every target and must be enabled only in an owned lab. Connections are direct: environment HTTP(S) proxies are ignored, DNS/IP policy is repeated at connect time, and sockets use only validated addresses while preserving the original HTTP Host and TLS SNI/hostname.

## Run

From a source checkout:

```bash
mkdir -p baselines reports/sarif
python3 tools/batch_audit.py examples/targets.json \
  --policy examples/policy.json \
  --allow-private \
  --jobs 2 \
  --json \
  --sarif-directory reports/sarif \
  --summary reports/summary.md > reports/batch.json
```

Installed package:

```bash
0xnull-headers-batch targets.json \
  --jobs 4 \
  --json \
  --sarif-directory reports/sarif \
  --summary reports/summary.md > reports/batch.json
```

| Option | Default | Purpose |
| :--- | :--- | :--- |
| `--jobs N` | `2` | Concurrent targets; range `1-8` |
| `--allow-private` | off | Permit private/loopback addresses for every target in an owned lab |
| `--json` | off | Emit aggregate machine-readable JSON |
| `--policy PATH` | off | Apply a schema-v1 expiring policy to every completed target |
| `--sarif-directory PATH` | off | Existing non-symlink directory for `<name>.sarif` files |
| `--summary PATH` | off | Atomically write aggregate Markdown |
| `--source-root PATH` | current directory | Repository root used for SARIF fingerprints |
| `--baseline-max-age DAYS` | `30` | Reject older baselines; range `1-365` |
| `--fail-on THRESHOLD` | `never` | Fail on current findings across completed targets |
| `--fail-on-new THRESHOLD` | `never` | Fail on new findings; every target must have a baseline |

## Policies

Validate the policy together with the exact batch URLs before execution:

```bash
0xnull-headers-policy validate examples/policy.json \
  --targets examples/targets.json
```

Every exact-target policy key must match an original `url` in the configuration. An unknown or stale target key aborts the batch before network access. Global overrides apply to every target; an exact-target rule replaces the global rule for that target. See [policy precedence and schema](policies.md).

Policy effects are applied before baseline comparison, SARIF generation, aggregate counts, and failure thresholds. Each completed target records `policy.suppressed` and `policy.severity_overrides` in JSON and Markdown.

## Aggregate JSON

The top-level `summary` contains `total`, `completed`, `failed`, `findings`, `new`, and `resolved` counts. Each target has either:

- `status: completed` with the normal audit fields, optional policy-effect counts, optional baseline diff, and optional `sarif_file`;
- `status: error` with a sanitized operational error.

A failed target does not discard successful reports from other targets. Operational errors take precedence and return exit `2`; otherwise threshold failures return `1`, and completed audits below threshold return `0`.

Baselines are updated only after that target's requested SARIF report has been written successfully. The aggregate Summary is written after all targets finish; an aggregate Summary failure returns `2`.

Reports contain target URLs and response-header observations. They do not contain response bodies. Protect reports accordingly before uploading or sharing them.
