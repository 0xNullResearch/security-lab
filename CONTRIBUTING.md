# Contributing

## Workflow

```bash
git switch main
git pull --ff-only
git switch -c feat/header-audit-rule
python3 -m pip install -r requirements-dev.txt
```

Keep modules small and dependency-free unless a dependency materially improves correctness. Add tests for success, malformed input, timeouts, redirects, and security boundaries. Use only local fixtures or explicitly authorized targets.

## Acceptance checks

```bash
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

Never commit `.env`, credentials, cookies, tokens, private keys, captured traffic, or identifying lab data. Put generated reports under `reports/`, which is ignored by Git.

## Commits

Use English Conventional Commits:

```text
feat: add csp directive analysis
fix: reject redirects to private addresses
docs: clarify authorized lab setup
test: cover malformed set-cookie headers
sec: enforce tls certificate validation
```

Open a pull request and inspect the diff and CI result before merging.
