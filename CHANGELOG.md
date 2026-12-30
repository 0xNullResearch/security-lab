# Changelog

Notable changes are documented here. The project follows [Semantic Versioning](https://semver.org/) and uses English [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.

## [Unreleased]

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
