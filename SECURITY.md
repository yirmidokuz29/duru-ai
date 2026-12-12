# Security Policy

Duru.ai is designed as a **local-first, fail-closed AI task orchestrator**. Security boundaries are enforced in code rather than left to documentation alone.

## Supported Versions

| Version / Branch | Supported |
|---|---|
| `main` (`0.6.x` / Pre-release) | Yes |
| `< 0.5.x` (Legacy pre-modular releases) | No |

## Core Security Invariants

The following invariants are enforced and verified by the automated regression test suite:

1. **Zero Paid API Leakage (`allow_paid = false`):**
   - `config/providers.toml` and `config/system.toml` enforce `allow_paid = false` by default.
   - Attempting to enable `allow_paid = true` or invoke a paid-tier provider stub (`xai_grok`) is rejected by core configuration and policy validation (`ConfigValidationError` / `DuruError`).
2. **Loopback-Only Local Services (`127.0.0.1`):**
   - The Dashboard (`127.0.0.1:8765`) and MCP HTTP server (`127.0.0.1:8766`) strictly bind to loopback addresses; `0.0.0.0` bindings are rejected.
   - Local HTTP endpoints enforce `Host`, `Origin`, CSRF (`X-Duru-CSRF`), and Bearer / PIN session protections against DNS rebinding and unauthorized local requests.
3. **Fail-Closed Runtime & Authenticated Human Approval:**
   - `DuruRuntime` and `DashboardServer` default to `RuntimeMode.STAGING` (fail-closed); CLI runtime mode selection restricts to `staging` or `production`.
   - High-risk task approvals (`POST /api/tasks/<task_id>/approve`) require loopback access, valid `Origin`, CSRF token, authenticated local PIN session, bound `expected_task_id`, and explicit `confirm_workspace_write=true`.
   - Skill approvals and registry records are cryptographically sealed (HMAC + Windows DPAPI key management on Windows).
4. **Centralized Tool Gateway & Least Privilege:**
   - Provider tool calls route exclusively through `WorkspaceToolGateway -> ToolRegistry -> ToolPermissionEnforcer -> ControlledWorkspaceToolExecutor`.
   - Base permissions default to `READ_ONLY`; `ANALYSIS`, `RESEARCH`, and `PLANNING` tasks cannot escalate to workspace write permissions.
   - Tool authorizations are single-use (`auth_id`) and thread-safe; skill revocation invalidates active permissions immediately.
5. **Two-Layer Workspace Path & AI-Memory Isolation:**
   - `duru.governance.path_guard` and `ControlledWorkspaceToolExecutor` reject path traversal (`../`), symbolic links, Windows NTFS junctions, reparse points, and access to protected paths or DPAPI key locations.
   - External AI-Memory sources are accessed **read-only** with SHA-256 integrity verification (`duru.governance.ai_memory_trust`); tampering triggers `POLICY_BLOCK` / `FAILED_POLICY`.
6. **Zero-Secret Logging & Repository Hygiene:**
   - `duru.governance.redaction` masks API keys, Bearer tokens, and secret patterns before writing logs, memory entries, handoff packets, or evaluation reports.
   - Runtime databases, DPAPI keys, PIN stores, `.env` files, client tokens, local overrides, and personal AI-Memory data are excluded via `.gitignore`.
7. **Antigravity CLI Fail-Closed Restriction:**
   - Until OS-level process/filesystem isolation is implemented (planned Phase 3.5+), `AntigravityG082Adapter` defaults to `os_isolation_verified=False` and `readonly_boundary_verified=False`, failing closed with `POLICY_BLOCK`.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities privately through GitHub's built-in reporting channel:

1. Navigate to the repository's **Security** tab:
   `https://github.com/yirmidokuz29/duru-ai/security/advisories/new`
2. Click **"Report a vulnerability"** and provide:
   - A clear description of the vulnerability and affected module(s) under `src/duru/`.
   - Step-by-step reproduction instructions (using isolated temporary directories, never real secrets or personal files).
   - Impact assessment (e.g., workspace boundary bypass, tool permission escalation, auth bypass, secret leak, `allow_paid` bypass).
   - Suggested remediation, if available.

### What to Expect

- **Acknowledgment:** Within 72 hours of receiving a private report.
- **Triage & Assessment:** Reproducible reports are prioritized based on severity and boundary impact.
- **Fix & Disclosure:** Fixes are developed and verified with regression tests before public disclosure. Credit is given to reporters who wish to be acknowledged.

## Out of Scope

- Local compromises where an attacker already has unrestricted OS administrator privileges on the user's host machine.
- Synthetic test strings (e.g., `nvapi-123456...`, `sk-proj-123456...`, `ghp_123456...`) explicitly placed inside `tests/` to verify secret redaction behavior.
