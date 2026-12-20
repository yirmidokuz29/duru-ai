<p align="center">
  <img src="docs/assets/logo.png" alt="Duru.ai Logo" width="200" />
</p>

# Duru.ai

> **Local-first, provider-independent, fail-closed AI task orchestrator with zero external Python dependencies.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Runtime%20Dependencies-0%20(Stdlib%20Only)-2ea44f.svg)](pyproject.toml)
[![CI Regression](https://github.com/yirmidokuz29/duru-ai/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

**Languages:** English | [Türkçe (README.tr.md)](README.tr.md)

---

## Overview

**Duru.ai** orchestrates software engineering and automation tasks across multiple AI providers in configurable priority order—preserving state, evidence, and safety boundaries across quota exhaustion, timeouts, or failures via **SHA-256-verified checkpoint and handoff packets (`HandoffPacket`)**.

Built as a clean-room **Python 3.11+** architecture with **zero external runtime dependencies** (`dependencies = []`), Duru.ai enforces security in code rather than relying on prompts:

- **Zero External Runtime Dependencies:** Pure Python standard library across **67 modules** organized into **9 layered packages** (`src/duru/`).
- **Strict Layered Integrity:** Verified **0** internal imports in `duru.core` and **0** circular dependencies across packages.
- **Fail-Closed Security Boundaries:** Loopback-only (`127.0.0.1`) MCP and Dashboard services, `allow_paid = false` policy enforcement, centralized `WorkspaceToolGateway` least-privilege tool control, two-layer workspace path/symlink/NTFS-junction guards, SHA-256 read-only AI-Memory verification, and HMAC/DPAPI-sealed human approval.
- **Multi-Tier Isolated Memory & Intelligence:** Workspace-isolated `WorkingMemory`, `ProjectMemory`, `EpisodicMemory`, `KnowledgeStore`, read-only `AiMemoryReader`, task classification, budget-bounded context assembly, adaptive execution planning, and independent result evaluation.

---

## 9-Module Layered Architecture (`src/duru/`)

```mermaid
flowchart TD
    OP["duru.operations (Composition Root, Runtime, Quota, Circuit Breaker)"]
    INTF["duru.interfaces (MCP Server stdio/HTTP + Local Dashboard)"]
    EXEC["duru.execution (Orchestrator, TaskPlan, Verifier, WorkspaceToolGateway)"]
    INTEL["duru.intelligence (Classifier, ContextAssembler, Strategy, Evaluator, Skills)"]
    PROV["duru.providers (Registry, NVIDIA NIM, Ollama Local, CLI & Future Stubs)"]
    DATA["duru.data (SQLite TaskStore, Working/Project/Episodic/Knowledge Memory, Handoff)"]
    INTEG["duru.integrations (Future External Platform Bridges — e.g. Grok Build Stub)"]
    GOV["duru.governance (Audit, PathGuard, Redaction, AI-Memory Trust, Skill Gate/Approval)"]
    CORE["duru.core (Immutable Models, Config, Budget, Errors, Protocols, Paths)"]

    OP --> INTF & EXEC & INTEL & PROV & DATA & GOV & CORE
    INTF --> EXEC & PROV & GOV & CORE
    EXEC --> INTEL & PROV & DATA & GOV & CORE
    INTEL --> DATA & GOV & CORE
    PROV --> DATA & GOV & CORE
    DATA --> GOV & CORE
    INTEG --> CORE
    GOV --> CORE
```

| # | Package | Modules | Verified Responsibilities |
|---:|---|---:|---|
| 1 | `duru.core` | 8 | Immutable data models (`TaskEnvelope`, `HandoffPacket`, `DuruPaths`, `SkillManifest`), config validation, thread-safe attempt budgets, error taxonomy, and runtime-checkable protocols. Zero imports from other `duru.*` packages. |
| 2 | `duru.data` | 10 | SQLite WAL `TaskStore`, workspace-isolated `WorkingMemory`, `ProjectMemory`, `EpisodicMemory`, `KnowledgeStore`, read-only `AiMemoryReader`, SHA-256 `HandoffPacket` store, and `WorkspaceLockManager`. |
| 3 | `duru.execution` | 8 | `TaskOrchestrator` (checkpoint & handoff), multi-step `TaskPlan`, centralized `WorkspaceToolGateway`, `ToolRegistry`, `ToolPermissionEnforcer`, `ControlledWorkspaceToolExecutor`, `VerificationRunner`, inbox, and managed subprocess runner. |
| 4 | `duru.governance` | 7 | `path_guard` (traversal/symlink/NTFS-junction/protected-path blocking), `ai_memory_trust` (SHA-256 integrity), `redaction` (secret masking), `audit` (structured JSONL), `skill_security_gate`, and `skill_approval` (HMAC + Windows DPAPI). |
| 5 | `duru.integrations` | 2 | Platform integration boundary—currently hosts the inactive `grok_build` placeholder (`enabled=false`, `allow_paid=false`). |
| 6 | `duru.intelligence` | 10 | `TaskClassifier`, `ContextAssembler`, `StrategySelector`, `ResultEvaluator` (independent evidence verification), `SkillPackage`, `SkillRegistry`, `SkillLoader`, prompt builder, and AI-Memory startup context loader. |
| 7 | `duru.interfaces` | 7 | **MCP Server** (`stdio` UTF-8 + `127.0.0.1:8766` HTTP, JSON-RPC 2.0, 8 tools, Bearer auth) and **Local Dashboard** (`127.0.0.1:8765`, CSRF/Origin/Host checks, fail-closed `RuntimeMode.STAGING`, PIN-authenticated task approval). |
| 8 | `duru.operations` | 5 | Composition Root (`DuruRuntime`), `CircuitBreaker`, `QuotaTracker`, and `RateLimiter`. |
| 9 | `duru.providers` | 9 | `ProviderRegistry` and adapters: `nvidia_nim`, `ollama_local`, fail-closed `antigravity_cli`, `mock_providers`, and disabled future placeholders (`xai_grok`). |

*(Plus `src/duru/__init__.py` — 67 Python modules total.)*

---

## Provider Independence & Current Chain

Provider ordering is never hardcoded in `duru.core`; it is configured in [`config/providers.toml`](config/providers.toml). Execution caps default to **`max_total_attempts_per_task = 7`** and **`max_handoffs_per_task = 3`** with `lease_ttl_seconds = 120`.

| Priority | Provider ID | Tier | Current Status |
|---:|---|---|---|
| 1 | `antigravity_g082` | `subscription` | Configured at priority 1, **fail-closed (`POLICY_BLOCK`) by default** until OS-level process/filesystem isolation is implemented (Phase 3.5+). |
| 2 | `nvidia_nim` | `free_tier` | **Active** — OpenAI-compatible NIM endpoint (`nvidia/nemotron-3.5-lightning-30b-a3b` + configured fallbacks, 30 RPM limiter, routed through `WorkspaceToolGateway`). |
| 3 | `ollama_local` | `free_tier` | **Active** — Local loopback endpoint (`http://127.0.0.1:11434`, `qwen3:4b-instruct-2507-q4_K_M`, routed through `WorkspaceToolGateway`). |
| 4 | `xai_grok` | `paid_api` | **Disabled Placeholder (Future Goal)** — `enabled = false`, `manual_only = true`, `tos_verified = false`, `allow_paid = false`. Never invoked in active chains. |

---

## Future Goal: xAI / Grok & Grok for Builders Integration

> **Honest Status:** **xAI / Grok integration is NOT active yet.**

Duru.ai is preparing for open-source publication and a future **Grok for Builders** application. Today, `src/duru/providers/xai_grok.py` and `src/duru/integrations/grok_build.py` exist strictly as **inactive, policy-gated architectural placeholders** (`enabled = false`, `allow_paid = false`) with zero live network or paid API calls.

Planned future integration milestones (only after program approval, ToS verification, explicit user opt-in, and hard budget/quota guardrails):
- Implementing a live `XaiGrokAdapter` behind the existing `ProviderAdapter` contract and `WorkspaceToolGateway` least-privilege sandbox.
- Integrating `GrokBuildIntegration` as an optional orchestration backend while preserving `allow_paid = false` as the default safety posture for all users.

See [`ROADMAP.md`](ROADMAP.md) for the full phase breakdown.

---

## Security & Privacy Highlights

- **Strict `allow_paid = false` Policy:** Enabling `allow_paid = true` or invoking paid stubs fails closed (`ConfigValidationError` / `DuruError`).
- **Centralized Non-Bypassable Tool Gateway:** All active provider tool calls flow through `WorkspaceToolGateway -> ToolRegistry -> ToolPermissionEnforcer -> ControlledWorkspaceToolExecutor` with `READ_ONLY` defaults, single-use thread-safe `auth_id` tokens, and immediate skill revocation.
- **Two-Layer Workspace & Symlink Protection:** Both the enforcer and executor block `../` traversal, symlinks, Windows NTFS junctions, reparse points, and access to protected paths or DPAPI key stores.
- **Fail-Closed Runtime & PIN-Authenticated Approvals:** `DuruRuntime` and `DashboardServer` default to `RuntimeMode.STAGING`. Workspace write approvals on `POST /api/tasks/<task_id>/approve` require loopback origin, CSRF token, authenticated local PIN session, task-bound `expected_task_id`, and explicit `confirm_workspace_write = true`.
- **AI-Memory V2 SHA-256 Verification:** External AI-Memory repositories are mounted strictly read-only and verified via SHA-256 before provider execution; tampering triggers `POLICY_BLOCK` / `FAILED_POLICY`.
- **Zero-Secret Hygiene:** Runtime SQLite databases, logs, `.env` files, tokens, PIN stores, DPAPI blobs, local overrides (`config/system.local.toml`), backups, and personal `AI-Memory` stores are excluded via [`.gitignore`](.gitignore) and masked by `duru.governance.redaction`.

See [`SECURITY.md`](SECURITY.md) for full invariants and private vulnerability reporting.

---

## Quick Start

### Requirements
- **Python `3.11+`** (no `pip install` required—zero third-party runtime dependencies)
- Optional local provider: [Ollama](https://ollama.com/) running on `http://127.0.0.1:11434` with `qwen3:4b-instruct-2507-q4_K_M`
- Optional cloud free-tier provider: `NVIDIA_NIM_API_KEY` set via environment variable (never committed to files)

### Configuration
Template configurations live in `config/system.toml` and `config/providers.toml`. Place machine-specific overrides in `config/system.local.toml` (gitignored) or environment variables (`DURU_PROJECT_ROOT`, `DURU_AI_MEMORY_ROOT`).

### Run the Full Regression Test Suite

**Windows (PowerShell):**
```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
python -m unittest discover -s tests -t . -v
```

**Linux / macOS (Bash):**
```bash
PYTHONPATH="$PWD/src:$PWD" python3 -m unittest discover -s tests -t . -v
```

### Start the MCP Server (`stdio` Mode)
```powershell
$env:PYTHONPATH = "$PWD\src"
python -c "import duru.operations, runpy; runpy.run_module('duru.interfaces.mcp', run_name='__main__')" --root "$PWD" --stdio
```

---

## Verified Test & Audit Results

Latest full regression verification in staging (`2026-12-12`, Python 3.14 on Windows with local Ollama `qwen3:4b-instruct-2507-q4_K_M`):

| Verification Suite | Scope | Result |
|---|---|---|
| **Full Staging Regression Suite** | 40 test modules (`tests/test_*.py`), Phases 2–5.3 & Master Architecture Phases 3.1–3.4.6.2 | **422 / 422 PASSED** (`0 FAILED`, `0 ERROR`, `0 SKIPPED`) |
| **Offline CI Regression Suite** | GitHub Actions workflow (`.github/workflows/ci.yml`, excluding live local Ollama daemon E2E test) | **421 / 421 PASSED** (`0 FAILED`) |
| **Static Architecture & Dependency Audit** | AST inspection across all 67 modules in `src/duru/` | **0** third-party imports, **0** `duru.core` internal imports, **0** circular dependencies |
| **Policy Invariant Audit** | `config/providers.toml`, `config/system.toml`, `XaiGrokAdapter`, `GrokBuildIntegration` | `allow_paid = false` enforced; `xai_grok` & `grok_build` disabled |

---

## Development Status

The public repository baseline is intentionally kept distinct from private staging work. See [Development Status](docs/DEVELOPMENT_STATUS.md) for the current publication boundary, staging progress, and provider/security status. Test counts in this README refer only to the source currently published in this repository.

## Documentation & Community

- [Turkish README (`README.tr.md`)](README.tr.md)
- [Development Roadmap (`ROADMAP.md`)](ROADMAP.md)
- [Changelog (`CHANGELOG.md`)](CHANGELOG.md)
- [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)
- [AI Agent Operating Rules (`AGENTS.md`)](AGENTS.md)
- [Code of Conduct (`CODE_OF_CONDUCT.md`)](CODE_OF_CONDUCT.md)

## License

Duru.ai is licensed under the **[Apache License, Version 2.0](LICENSE)**.
