# ROADMAP.md — Duru.ai Development Roadmap

This roadmap tracks verified architectural milestones across Duru.ai's development phases without altering historical phase structure. Unimplemented capabilities are explicitly marked as **Planned**.

---

## Phase 1–5.3: Foundation, Multi-Provider Handoff & Unified Core *(Completed)*

- [x] **Phase 1 — Environment & Security Architecture:** Modular design, zero-secret policy, loopback-only local boundary, clean-room architecture (zero external Python dependencies, Python 3.11+ stdlib only).
- [x] **Phase 2 — Core Task Engine & Failover:** SQLite WAL `TaskStore`, atomic task claiming (`try_claim_task`), SHA-256 `HandoffPacket`, `WorkspaceLockManager`, `CircuitBreaker`, `VerificationRunner`, `Redactor`, `AuditLogger`, and bounded retry/handoff budgets (`max_total_attempts_per_task = 7`, `max_handoffs_per_task = 3`).
- [x] **Phase 3 (Legacy Providers) — Provider Adapters & Rate Limiting:** `ProviderAdapter` contract, `ProviderRegistry`, `ManagedSubprocessRunner`, `RateLimiter`, `NvidiaNimAdapter` (free tier, 30 RPM), and policy-enforced passive placeholders.
- [x] **Phase 4 & 4.1 — MCP Bridge & Local Dashboard:** JSON-RPC 2.0 MCP server (`stdio` UTF-8 + `127.0.0.1:8766` HTTP, 8 tools, Bearer auth), local Dashboard (`127.0.0.1:8765`, CSRF/CSP/Origin/Host protection), single-instance `DuruRuntime`, and ChatGPT Desktop / Codex local plugin manifests (`plugins/chatgpt/`).
- [x] **Phase 5.1–5.3 — Stability, Multi-Step Task Plans & Local Ollama:** Configurable NVIDIA model fallback (`nvidia/nemotron-3.5-lightning-30b-a3b`), `health_status` vs. `readiness` separation, multi-step `TaskPlan` execution, and local `OllamaLocalAdapter` (`http://127.0.0.1:11434`, `qwen3:4b-instruct-2507-q4_K_M`) with live failover/handoff verification.

---

## Master Architecture Phase 2.4.x: 9-Module Refactoring & Release Hygiene *(Completed)*

- [x] **9-Module Layered Package Structure (`src/duru/`):** `core`, `data`, `execution`, `governance`, `integrations`, `intelligence`, `interfaces`, `operations`, `providers` with zero circular dependencies and zero `duru.core` internal imports.
- [x] **AI-Memory V2 SHA-256 Trust Verification:** Read-only startup verification (`ai_memory_trust`) halting execution on tampering (`POLICY_BLOCK` / `FAILED_POLICY`).
- [x] **Staging Isolation & Release Governance:** Keep a Changelog standard, version consistency (`0.6.0`), and private GitHub repository (`yirmidokuz29/duru-ai`) initialization.

---

## Master Architecture Phase 3.1–3.4.6.2: Memory, Intelligence, Skills & Tool Security *(Completed in Staging)*

- [x] **Phase 3.1 — Core Protocols & Immutable Models:** Runtime-checkable protocols (`duru.core.protocols`), deeply immutable dataclasses (`duru.core.models`, `duru.core.skill_models`), deny-by-default permission model, and thread-safe SQLite attempt budget enforcement.
- [x] **Phase 3.2 — Multi-Tier Isolated Memory Architecture:**
  - `WorkingMemory` (checkpoint/handoff-aware per-task state)
  - `ProjectMemory` (workspace-scoped persistent architectural decisions)
  - `EpisodicMemory` (verified execution experiences)
  - `AiMemoryReader` (strictly read-only, SHA-256 verified external AI-Memory V2 reader)
  - `KnowledgeStore` (structured workspace-isolated knowledge foundation)
- [x] **Phase 3.3 — Intelligence Layer & Runtime Integration:**
  - `TaskClassifier` (task intent, complexity, risk, and ambiguity analysis)
  - `ContextAssembler` (priority-ordered, budget-bounded context assembly)
  - `StrategySelector` (adaptive execution planning)
  - `ResultEvaluator` (independent evidence verification & anti-false-claim enforcement)
  - Full non-bypassable integration into the normal `submit_task` / `run_task` entrypoint.
- [x] **Phase 3.4 (3.4.1–3.4.6.2) — Skill System, Trusted Approval & Centralized Tool Gateway:**
  - `SkillPackage` standard, `SkillSecurityGate`, `SkillRegistry`, and `SkillLoader`.
  - `TrustedApprovalAuthority` with HMAC + Windows DPAPI sealed approval/registry records.
  - Centralized `WorkspaceToolGateway -> ToolRegistry -> ToolPermissionEnforcer -> ControlledWorkspaceToolExecutor` with single-use `auth_id`, least-privilege `READ_ONLY` defaults, and two-layer symlink/NTFS-junction/protected-path guards.
  - Fail-closed `RuntimeMode.STAGING` defaults in `DuruRuntime` & `DashboardServer`, CLI runtime-mode hardening, and PIN-authenticated task approval (`POST /api/tasks/<task_id>/approve`).
  - Fail-closed `AntigravityG082Adapter` restriction (`POLICY_BLOCK` by default until OS isolation is implemented).

---

## Phase 3.5+ & Future Milestones *(In Progress in Private Staging; Public Release Pending)*

> **Publication boundary:** Groups 1–10 of the private Phase 3.5 staging work were reported complete on 2026-12-12; Group 11 remains pending. Those changes have not been transferred to this public source tree. The published code therefore retains the fail-closed G082 restriction, and the OS-level isolation milestone below remains **not implemented** until independently verified and published. See [Development Status](docs/DEVELOPMENT_STATUS.md).


- [ ] **Phase 3.5 — Windows OS-Level Process & Filesystem Isolation:** OS-enforced sandboxing (Restricted Token / AppContainer / Job Object) for external CLI providers (`AntigravityG082Adapter`) before lifting the fail-closed `POLICY_BLOCK` default.
- [ ] **Multi-Agent Coordination Layer:** Protocol-driven multi-agent collaboration with shared attempt budget ceilings and workspace isolation.
- [ ] **xAI / Grok & Grok for Builders Integration *(Future Goal)*:**
  - Activate `src/duru/providers/xai_grok.py` and `src/duru/integrations/grok_build.py` **only** in a future phase after Grok for Builders program acceptance, ToS verification, explicit user opt-in, and strict cost/quota guardrails are established.
  - Until then, `xai_grok` and `grok_build` remain strictly disabled placeholders (`enabled = false`, `allow_paid = false`).
- [ ] **Additional Open & Local Provider Adapters:** Clean-room adapter templates for additional local runtimes (e.g., LM Studio, vLLM) and free-tier APIs under the same `WorkspaceToolGateway` security boundary.
- [ ] **Automated Release & Signed Tagging Pipeline:** Semantic versioned public releases (`v0.6.0+`) after completing pre-publication privacy/history checks.
