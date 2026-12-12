## Summary
Provide a concise summary of what this pull request changes and why.

## Related Issue(s)
Closes #

## Type of Change
- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Security hardening / policy enforcement
- [ ] Documentation update
- [ ] Tests / CI improvement

## Architectural & Security Checklist
- [ ] **Zero external runtime dependencies:** `pyproject.toml` retains `dependencies = []` (Python 3.11+ stdlib only).
- [ ] **9-module boundary compliance:** `duru.core` has zero `duru.*` imports and there are zero circular dependencies across packages.
- [ ] **Paid API policy preserved:** `allow_paid = false` remains enforced by default; no paid provider calls enabled.
- [ ] **Tool & workspace safety preserved:** No bypass of `WorkspaceToolGateway`, `ToolPermissionEnforcer`, or `path_guard`.
- [ ] **No secrets, PII, or local state:** Verified zero real API keys, tokens, PINs, `.env` files, DPAPI blobs, runtime DBs, personal paths, or `AI-Memory` content.
- [ ] **Isolated tests added/updated:** All tests run in `tempfile.TemporaryDirectory` without modifying external directories.
- [ ] **Documentation updated:** `README.md`, `README.tr.md`, `CHANGELOG.md`, or `ROADMAP.md` updated where applicable.

## Test Verification
Paste the command used and exact pass/skip summary:
```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
python -m unittest discover -s tests -t . -v
```
- Result: `___ PASSED / ___ SKIPPED / 0 FAILED`
