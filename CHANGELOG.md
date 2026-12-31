# Changelog

Notable changes are documented here. The project follows [Semantic Versioning](https://semver.org/) and uses English [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

## [Unreleased]

## [1.4.0] - 2026-12-31

### Added

- Full batch mode in the composite Action with mutually exclusive `target` / `targets` inputs, bounded `jobs`, policy support, aggregate outputs, Step Summary, and report artifacts even when individual targets fail.
- Schema-v1 expiring policies with global and exact-target `report` / `suppress` actions, severity overrides, mandatory rationale, offline target validation, and JSON/text/Markdown effect counts.
- Offline `0xnull-headers-policy validate`, `list-rules`, and `explain` commands backed by a registry of all 24 built-in rules.
- Wheel and source-distribution release pipeline with isolated installation, CycloneDX JSON SBOM, SHA-256 checksums, build-provenance attestation, and immutable-release verification.
- Batch and single-target matrix workflow examples, sourced tool comparison, policy guide, release runbook, and refreshed real loopback terminal evidence.
- Deterministic hostile-input parser fuzzing and integration coverage for policy effects; 134 tests total.

### Changed

- SARIF tool metadata and package version now report 1.4.0; rule help links point to the maintained rule reference.
- Trusted Code Scanning demonstration uploads only the hardened informational result on `refs/heads/main`; intentionally insecure demo findings remain artifacts and are not published as actionable main-branch alerts.
- Release builds check out the exact reviewed target SHA instead of building the current default-branch head.

### Fixed

- Batch reports remain available for successful targets when another target has an operational error; Code Scanning upload remains single-target-only to avoid ambiguous alert anchors.
- Header normalization converts unusual `email.header.Header` values safely instead of crashing on malformed Unicode during deterministic parser fuzzing.
- Shipped policy and target examples now validate as one coherent offline configuration.
- Non-string policy actions and severities now follow the normal validation-error path, and socket-construction failures fall through to remaining validated addresses.
- The complete batch workflow example starts and stops its owned loopback demo and explicitly enables the required private-address exception.
- Demo Server identification no longer emits trailing whitespace into captured reports.

### Security

- DNS resolution and public-IP validation are repeated at actual connection time; sockets connect only to validated resolved addresses, closing the preliminary-validation/DNS-rebinding gap.
- Direct-only transport ignores environment HTTP(S) proxies, preserves the original HTTP Host, and retains the original TLS SNI/hostname for certificate verification.
- Redirect targets retain exact URL validation, standard TLS verification, bounded timeouts, five-redirect and response-size limits; `--allow-private` remains an explicit owned-lab override.
- Policies fail closed before network access when expired and reject unknown rules, duplicate keys, wildcards, symbolic links, oversized input, and stale exact-target batch entries.
- Runtime remains standard-library-only; development dependencies are pinned and audited.

## [1.3.0] - 2026-12-30

### Added

- Strict schema-v1 batch audits for 1–64 targets with bounded concurrency, ordered aggregate JSON, per-target operational isolation, and independent SARIF files.
- Escaped Markdown summaries for local CLI, batch audits, and GitHub Actions Step Summary.
- Baseline-aware Action inputs, finding-count outputs, optional JSON/SARIF/Markdown artifacts, and pinned `actions/upload-artifact` v7.0.2.
- Semantic CSP, HSTS, clickjacking, cookie-prefix, SameSite=None, invalid-header, and wildcard-credentialed CORS checks with a complete rule reference.
- Installable wheel metadata and `0xnull-headers` / `0xnull-headers-batch` console entrypoints.
- One hundred nine deterministic tests with 91% branch coverage and local wheel installation verification.

### Changed

- Demo access logs now use stderr, keeping machine-readable stdout clean during concurrent batch execution.
- Baselines are updated only after requested SARIF and Markdown outputs are written successfully.
- Development and release documentation now distinguishes single-target Action uploads from independent batch SARIF reports.
- Network documentation uses SSRF-resistant terminology and explicitly requires external egress controls for hostile-DNS environments.

### Fixed

- Malformed target URLs now become per-target operational errors instead of aborting aggregate batch reports.
- CSP parsing preserves the first occurrence of each directive, matching browser behavior.
- HSTS parsing accepts only bounded ASCII digits and converts invalid values into findings instead of crashes.
- Markdown summaries neutralize response-controlled image/link delimiters in addition to HTML, table, and code-span characters.
- CSP `default-src` is now evaluated only when `script-src` is absent, and quoted HSTS `max-age` values are unescaped before bounded numeric validation.
- Baseline collision checks resolve parent-directory aliases before parallel target execution.
- CSP evaluation handles comma-separated policies and the effective `script-src-elem` / `script-src-attr` fallback chains.
- Privacy guidance now treats Step Summary as an independent publication channel that must be disabled alongside both upload options when required.
- CSP nonce/hash expressions require valid nonempty Base64-value syntax before suppressing inline findings.
- Malformed HTTP protocol responses now become per-target operational errors without discarding successful batch reports.
- HSTS directive parsing accepts permitted whitespace around `=` while retaining strict numeric validation.

### Security

- Added pinned Zizmor analysis for repository workflows and the composite Action.
- Documented the narrow self-repository exception required to test the checked-out pull-request revision.
- Batch configuration, concurrency, target count, timeouts, Markdown output, and report directories have explicit validation and bounds.
- Artifact upload is opt-in because reports contain target URLs and response-header observations.
- Package builds require `setuptools>=84.1.0`; development dependencies pin the audited release.

## [1.2.1] - 2026-12-30

### Fixed

- Replaced custom SHA-256 alert identities with GitHub-compatible `primaryLocationLineHash` values, eliminating `upload-sarif` inconsistent-fingerprint warnings.
- Added deterministic fallback behavior: unavailable anchor sources leave fingerprints empty for the official upload Action to backfill.
- Handled anchor symlink loops as unavailable fingerprint sources instead of aborting report generation.
- Added official GitHub reference verification, CRLF/UTF-16 test vectors, and forty-seven deterministic tests with 88% branch coverage.

### Security

- Fingerprint sources are limited to 4 MiB and must resolve inside the repository root; symlink escapes are rejected from local hashing.

## [1.2.0] - 2026-12-30

### Added

- SARIF 2.1.0 export with rule metadata, severity mapping, deterministic fingerprints, and baseline summaries.
- `--sarif` and `--sarif-location` CLI options with atomic writes, symbolic-link rejection, and a 1 MiB output limit.
- Composite GitHub Action with optional Code Scanning upload and threshold-preserving exit behavior.
- Trusted-main Code Scanning workflow, pull-request generation checks, and fork-safe upload defaults.
- Loopback-only demo server, Nginx defensive-header snippet, real JSON/SARIF demo artifacts, and integration documentation.
- Forty-two deterministic tests, including offline validation against the official OASIS SARIF schema.

### Security

- Repository alert anchors reject absolute paths, parent traversal, Windows paths, and URLs.
- Action inputs are passed through environment variables rather than interpolated into shell commands.
- Code Scanning upload is disabled for pull-request generation tests; `pull_request_target` is not used.
- Runtime remains standard-library-only; `jsonschema` is development-only.

## [1.1.0] - 2026-12-30

### Added

- Versioned JSON baselines with target binding, a 30-day default expiration, and a 1 MiB input limit.
- Deterministic `new`, `resolved`, `changed`, and `unchanged` finding diffs, including duplicate findings.
- Atomic baseline writes with symbolic-link rejection and restrictive file permissions.
- `--baseline`, `--save-baseline`, `--baseline-max-age`, and `--fail-on-new` CLI options.
- Twenty-seven deterministic tests covering baseline validation, diff behavior, CLI integration, failure codes, and non-destructive oversized-write rejection.
- Immutable GitHub Action references, Dependabot update configuration, and pull-request dependency review.

### Changed

- JSON reports include a `baseline` object when `--baseline` is supplied; existing top-level report fields remain compatible.
- The audit User-Agent now identifies version 1.1.

### Security

- Baselines must match the exact audited target, include a timezone-aware timestamp, and expire after a bounded interval.
- `--fail-on-new` requires an explicit baseline and exits before network access when the argument is missing.

## [1.0.0] - 2026-12-30

### Added

- Passive HTTP security-header and cookie-attribute audit with human-readable and JSON reports.
- Configurable failure thresholds, bounded timeouts, a five-redirect limit, and a 1024-byte response-body cap.
- Thirteen deterministic unit tests using a local threading HTTP server.
- Audit-pipeline diagram, control-coverage documentation, lab-report template, and isolated mobile-research checklist.
- Real `example.com` JSON report and documented local verification evidence.
- Pinned development tooling for pytest, Ruff, branch coverage, and dependency auditing.

### Security

- HTTP/HTTPS-only targets with credential, hostname, port, and DNS validation.
- Non-public IP addresses blocked by default, including every redirect target; `--allow-private` is an explicit lab override.
- Standard TLS certificate verification; response content is never executed.
- Security policy with supported versions and private vulnerability-reporting instructions.

### Known limitations

- Header and cookie observations establish neither exploitability nor application security.
- Only Python 3.12 was executed locally for this release; Python 3.11–3.13 are the target support matrix.
- The captured third-party response is an example snapshot and will change over time.
