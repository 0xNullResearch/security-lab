# Choosing an HTTP-header review tool

Security Lab is optimized for **repeatable regression gates and repository evidence**, not for replacing every website scanner. The comparison below is deliberately limited to capabilities documented by each project; it was reviewed on 2026-12-31.

| Capability | 0xNull Security Lab | MDN HTTP Observatory | SecurityHeaders |
| :--- | :--- | :--- | :--- |
| Primary workflow | Local CLI and GitHub Actions CI | Hosted scanner, CLI, JSON API, self-hosted scanner | Hosted scanner and authenticated JSON API |
| Result model | Per-rule severity, evidence, and remediation | Tests plus numeric score and letter grade | Header observations and letter grade |
| Exact-target regression baselines | Yes: `new`, `resolved`, `changed`, `unchanged` | Scan history; no repository baseline file contract documented | No repository baseline file contract documented |
| Bounded multi-target batch document | Yes: 1–64 targets, 1–8 workers, ordered aggregate JSON | Invoke the CLI/API per target | Invoke the API per target |
| Expiring policy exceptions | Yes: global and exact-target suppressions or severity overrides with mandatory rationale | Not part of the documented scan result contract | Not part of the documented API result contract |
| SARIF 2.1.0 and GitHub Code Scanning | Built in, with stable location fingerprints and single-target categories | Not the documented native output | Not the documented native output |
| Offline operation | Rule validation and parser tests; audits require a reachable target | Local scanner supports on-premises execution | Hosted service |
| Runtime dependencies for the installed auditor | Python 3.11+ standard library only | Node.js/npm; the local API server also uses PostgreSQL | Hosted service |
| Additional assessment context | Narrow header/cookie baseline | Documented tests also cover areas such as SRI, CORP, and HTTPS redirection | Broad hosted header report; see the current service documentation |

## When to choose each

**Choose Security Lab** when a deployment must fail on a new header regression, several owned environments need one batch report, exceptions must expire, or SARIF/artifact evidence must be produced without sending the target to a third-party scanner.

**Choose MDN HTTP Observatory** when a score/grade, its broader documented test set, scan history, or the MDN remediation guidance is the primary goal. Its official CLI returns JSON, and the public `POST /api/v2/scan` endpoint accepts a `host` query parameter; the documented default cooldown is one scan per host per minute.

**Choose SecurityHeaders** when its hosted grade and report format are the desired review workflow. Its official API documentation requires an `x-api-key` and the `q`, `hide`, and `followRedirects` query parameters. Check the current service terms before designing a new automation integration.

## Complement, not substitute

A strong pipeline can use Security Lab for repository regression gates and a broader scanner for periodic independent review. None of these tools proves application security, exploitability, TLS configuration quality, dependency safety, or business-logic correctness by itself.

## Official sources

- [MDN HTTP Observatory source, CLI, local deployment, and JSON API](https://github.com/mdn/mdn-http-observatory)
- [MDN HTTP Observatory overview and test guidance](https://developer.mozilla.org/en-US/observatory)
- [SecurityHeaders API documentation](https://securityheaders.com/api/docs/)
