# AGENTS.md — Duru.ai Developer & AI Agent Operating Rules

In project discussions, “Gökçe” refers to GPT/ChatGPT. “Duru” refers to the local personal assistant developed in this project. Keep technical model and API identifiers unchanged.

This file defines **binding architectural, security, and testing rules** for all AI coding agents and automation tools working on the **Duru.ai** repository.

---

## 1. Protected Boundaries & Workspace Isolation

1. **Stay inside the active repository workspace:** Never modify external repositories, personal knowledge vaults (such as external `AI-Memory` directories), backup archives, or production deployment folders outside `${DURU_PROJECT_ROOT}` unless explicitly instructed by the user.
2. **Never modify user account credentials:** Existing CLI/IDE authentication profiles (`~/.gemini/`, `~/.codex/auth.json`, OS Credential Manager entries, DPAPI keys) must never be read, copied, modified, or deleted.
3. **Zero AGPL / third-party code copying:** Any external research reference (such as `research/`) is strictly excluded from version control and must never be copied into `src/duru/`. All code in Duru.ai must be clean-room and compatible with **Apache License 2.0**.
4. **Isolated test execution:** All automated tests must run inside isolated temporary directories (`tempfile.TemporaryDirectory`) and must never write to real user workspaces or production paths.

---

## 2. Zero-Secret & Privacy Policy

1. **No secret reading or disclosure:** API keys (`NVIDIA_NIM_API_KEY`, `OPENAI_API_KEY`, `XAI_API_KEY`, etc.), OAuth tokens, PINs, passwords, `.env` files, and `*.dpapi` blobs must **never** be logged, printed in reports, committed, or written to documentation.
2. **Runtime injection only:** Credentials are supplied only at runtime via environment variables or OS-native protected storage (e.g., Windows DPAPI / Credential Manager).
3. **Mandatory redaction:** All structured logs, memory entries, handoff packets, and evaluation reports must pass through `duru.governance.redaction` before persistence.
4. **No PII or personal machine paths in public files:** Public documentation, templates, and configurations must not contain personal emails, personal usernames, or machine-specific local paths.

---

## 3. Architecture & Dependency Invariants (`src/duru/`)

Duru.ai enforces a **9-module layered architecture** with **zero external Python runtime dependencies** (`Python >= 3.11`, stdlib only, `pyproject.toml`: `dependencies = []`):

1. `duru.core` — **Zero** imports from any other `duru.*` package.
2. `duru.governance` & `duru.integrations` — Import only `duru.core`.
3. `duru.data`, `duru.intelligence`, `duru.providers` — Import only `duru.core`, `duru.governance` (and `duru.data` where permitted).
4. `duru.execution` — Orchestrator, task plans, verifier, and centralized `WorkspaceToolGateway`.
5. `duru.interfaces` — MCP server (`stdio` + `127.0.0.1:8766`) and Local Dashboard (`127.0.0.1:8765`).
6. `duru.operations` — Composition Root (`DuruRuntime`), circuit breaker, quota, and rate limiting.
7. **Zero circular dependencies** across packages.

---

## 4. Network, Paid API & Security Controls

1. **Strict `allow_paid = false` policy:** Paid/pay-as-you-go API calls are forbidden by default (`ConfigValidationError` if `allow_paid = true`). Future paid providers (including `xai_grok` / `grok_build`) remain disabled placeholders (`enabled = false`, `manual_only = true`, `allow_paid = false`) until explicitly approved in a future phase.
2. **Loopback-only local servers:** Dashboard (`127.0.0.1:8765`) and MCP HTTP (`127.0.0.1:8766`) bind strictly to `127.0.0.1` (`0.0.0.0` is rejected) with `Host`, `Origin`, CSRF, Bearer, and PIN-session enforcement.
3. **Fail-closed runtime & human approval:** `DuruRuntime` and `DashboardServer` default to `RuntimeMode.STAGING`. High-risk workspace write approvals require authenticated local PIN session, CSRF/Origin validation, task-bound `expected_task_id`, and explicit `confirm_workspace_write = true`.
4. **Non-bypassable Tool Gateway:** All provider workspace tool calls must route through `WorkspaceToolGateway -> ToolRegistry -> ToolPermissionEnforcer -> ControlledWorkspaceToolExecutor`. Raw `tool_executor` factories or bypass paths are forbidden.
5. **Two-layer path & AI-Memory protection:** `duru.governance.path_guard` and `ControlledWorkspaceToolExecutor` block path traversal (`../`), symlinks, NTFS junctions, reparse points, and writes to protected paths. External AI-Memory access is strictly read-only with SHA-256 verification.
6. **Antigravity CLI restriction:** Until OS-level process/filesystem isolation is implemented (Phase 3.5+), `AntigravityG082Adapter` fails closed (`POLICY_BLOCK`) by default.
7. **No unauthorized Git/Remote mutations:** Never run `git commit`, `git push`, `git tag`, history rewrites, or repository visibility changes without explicit user approval.

---

## 5. Development, Verification & Documentation Standards

1. **Verified facts vs. roadmap goals:** Never present unimplemented or inactive features (such as xAI / Grok integration or OS-level isolation) as completed.
2. **Test requirement:** Every module or behavior change must be accompanied by unit/contract tests in `tests/` and verified with the full regression suite (`PYTHONPATH=src;. python -m unittest discover -s tests -t . -v`).
3. **Documentation sync:** Architectural or behavioral changes must keep `README.md`, `README.tr.md`, `CHANGELOG.md`, and `ROADMAP.md` synchronized.
