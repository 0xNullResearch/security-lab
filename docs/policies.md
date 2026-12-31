# Expiring audit policies

Policies provide reviewed, temporary exceptions without editing detection code. They work in single-target and batch modes. Policy files are parsed and validated before any network request.

## Schema v1

[`examples/policy.json`](../examples/policy.json) is a complete example that matches [`examples/targets.json`](../examples/targets.json):

```json
{
  "schema_version": 1,
  "rules": {
    "technology_disclosure": {
      "action": "suppress",
      "reason": "Informational product banners are accepted for this example; actionable findings remain enabled",
      "expires": "2027-12-31"
    }
  },
  "targets": {
    "http://127.0.0.1:8000/insecure": {
      "rules": {
        "content_security_policy": {
          "action": "report",
          "severity": "high",
          "reason": "The local demo treats a missing content security policy as a release-blocking regression",
          "expires": "2027-12-31"
        }
      }
    }
  }
}
```

| Field | Rules |
| :--- | :--- |
| `schema_version` | Required; must be `1` |
| `rules` | Optional global rule map; at most 64 entries |
| `targets` | Optional exact-target map; at most 64 original target URLs |
| `action` | Required: `report` or `suppress` |
| `reason` | Required nonempty review justification, at most 500 characters |
| `expires` | Required `YYYY-MM-DD`; must be later than the current UTC date |
| `severity` | Optional for `report`: `high`, `medium`, `low`, or `info`; forbidden for `suppress` |

Unknown fields, unknown rules, duplicate JSON keys, wildcard targets, credentials in URLs, symbolic-link policy files, and expired overrides are rejected. Input is limited to 256 KiB. No regular expressions or hostname-wide exceptions are supported.

## Override precedence

1. Global `rules` apply to every target.
2. An entry under `targets.<exact-url>.rules` replaces the global entry for the same rule.
3. `suppress` removes matching findings from reports and threshold evaluation.
4. `report` keeps matching findings; an optional `severity` changes their severity before baseline comparison and failure thresholds are evaluated.

Exact-target matching uses the **original configured URL**, including scheme, explicit port, path, and query. It does not match a redirect destination, another path on the same host, or a normalized variant. In batch mode, every exact-target key must exist in the targets document. This prevents a stale or broad exception from silently affecting an unintended environment.

A target-specific `report` without `severity` can be used to cancel a global suppression for that target.

## Offline validation and rule discovery

```bash
0xnull-headers-policy validate examples/policy.json \
  --targets examples/targets.json

0xnull-headers-policy list-rules
0xnull-headers-policy list-rules --json
0xnull-headers-policy explain content_security_policy
0xnull-headers-policy explain content_security_policy --json
```

These commands perform no network requests. Direct source-checkout equivalents are available through `python3 tools/policy_cli.py`.

## Run with a policy

Single target:

```bash
0xnull-headers https://example.com \
  --policy policy.json \
  --fail-on medium \
  --json > report.json
```

Batch:

```bash
0xnull-headers-batch examples/targets.json \
  --policy examples/policy.json \
  --allow-private \
  --json > reports/batch.json
```

The JSON report includes actual policy effects per completed target:

```json
"policy": {
  "suppressed": 1,
  "severity_overrides": 1
}
```

Counts represent affected finding occurrences, not the number of configured rules. Text and Markdown summaries expose the same counts. Suppressed findings are not included in SARIF, baselines, aggregate counts, or failure thresholds.

## Operational and security boundaries

- Treat policy changes as code-reviewed risk acceptance. Include an owner, ticket, or deployment context in `reason` when your organization requires it.
- An expired policy fails closed with exit `2`; it does not silently revert to unrestricted reporting or continue with stale exceptions.
- Policies reduce or reclassify observations; they do not remediate the target and must not be presented as a fix.
- Policy files and reports can contain internal URLs and review rationale. Protect them like other operational metadata.
- The shipped example intentionally expires on `2027-12-31`; replace its dates and rationale for real use.
