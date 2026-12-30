## Summary

<!-- State the problem, the smallest effective change, and any linked issue. -->

## Verification

<!-- Paste commands and actual results; do not replace them with unchecked claims. -->

- [ ] `python3 -m compileall -q tools tests`
- [ ] `python3 -m ruff format --check .`
- [ ] `python3 -m ruff check .`
- [ ] `python3 -m coverage run -m pytest && python3 -m coverage report`
- [ ] `python3 -m pip_audit --requirement requirements-dev.txt`
- [ ] `git diff --check`
- [ ] New behavior has deterministic tests and negative cases.

## Security and data handling

- [ ] No secrets, personal data, private infrastructure, or unauthorized targets are included.
- [ ] URL, file, network, and parsing boundaries fail closed where applicable.
- [ ] New dependencies are justified, pinned for development, and audited.
- [ ] Documentation distinguishes observed evidence from assumptions and limitations.

## Rollback and compatibility

<!-- Note behavior changes, migration needs, and how to revert safely. Write "None" when applicable. -->
