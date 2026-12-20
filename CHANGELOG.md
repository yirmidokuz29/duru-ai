# Changelog

All notable changes to **Duru.ai** are documented in this file.

This project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

> **Note:** Target next version is `v0.6.0` (no release tag created yet). Future capabilities—such as live xAI / Grok integration and Windows OS-level CLI sandboxing—are **not** active yet and are excluded from completed entries.

### Added
- **Public Development Status:** Added `docs/DEVELOPMENT_STATUS.md` to distinguish the published repository baseline from Phase 3.5 and 7.3 staging progress and document the public release gate.
- **Open-Source Release Package:**
  - `README.md` (English) and `README.tr.md` (Turkish) aligned with the verified 9-module / 67-module architecture, current 422-test regression baseline, and honest future xAI / Grok roadmap.
  - `LICENSE` (Apache License 2.0 — verified compatible with zero external runtime dependencies).
  - `CONTRIBUTING.md`, `SECURITY.md`, and `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1).
  - GitHub Issue Templates (`.github/ISSUE_TEMPLATE/bug_report.md`, `feature_request.md`, `config.yml`) and Pull Request template (`.github/pull_request_template.md`).
  - GitHub Actions CI workflow (`.github/workflows/ci.yml`) enforcing zero external dependencies, 9-module DAG integrity, `allow_paid = false`, and offline regression tests on Windows Python 3.11/3.12.
- **Master Architecture Phase 3.1 — Core Protocols & Immutable Data Models:**
  - Runtime-checkable protocols (`duru.core.protocols`), immutable skill and task models (`duru.core.models`, `duru.core.skill_models`), deny-by-default permissions, and concurrent SQLite attempt budget enforcement.
- **Master Architecture Phase 3.2 — Multi-Tier Isolated Memory Architecture:**
  - `WorkingMemory`, `ProjectMemory`, `EpisodicMemory`, `KnowledgeStore`, and strictly read-only SHA-256-verified `AiMemoryReader` under `src/duru/data/`.
- **Master Architecture Phase 3.3 — Intelligence Layer & Runtime Integration:**
  - `TaskClassifier`, `ContextAssembler`, `StrategySelector`, and `ResultEvaluator` under `src/duru/intelligence/`, wired non-bypassably into normal task execution.
- **Master Architecture Phase 3.4 (3.4.1–3.4.6.2) — Skills, Trusted Approvals & Centralized Tool Gateway:**
  - `SkillPackage`, `SkillSecurityGate`, `SkillRegistry`, `SkillLoader`, and HMAC + Windows DPAPI `TrustedApprovalAuthority`.
  - Centralized `WorkspaceToolGateway -> ToolRegistry -> ToolPermissionEnforcer -> ControlledWorkspaceToolExecutor` with single-use thread-safe `auth_id` and two-layer symlink/NTFS-junction/protected-path guards.
- **Release Governance & Portable Configuration:**
  - Portable `protected_paths` resolution via `config/system.local.toml` and environment variables (`DURU_PROTECTED_PATHS`, `DURU_AI_MEMORY_ROOT`, `DURU_AI_MEMORY_SOURCES`, `DURU_PRODUCTION_ROOT`, `DURU_BACKUP_ROOT`).

### Changed
- Strengthened `.gitignore` to explicitly block `AI-Memory` stores, personal/local configs (`*.local.*`, `*.secret.*`), PIN stores, HMAC/DPAPI secrets, runtime databases/logs, and backup archives.
- Updated `AGENTS.md` and `ROADMAP.md` to reflect the verified 9-module `src/duru/` architecture and workspace-agnostic public repository boundaries.
- Enforced fail-closed `RuntimeMode.STAGING` defaults in `DuruRuntime` and `DashboardServer` and restricted CLI `--runtime-mode` to `staging` or `production`.

### Fixed
- Removed raw `tool_executor` factory bypass paths so all provider workspace tool executions traverse `WorkspaceToolGateway`.
- Hardened Dashboard task approval (`POST /api/tasks/<task_id>/approve`) with mandatory loopback, `Origin`, CSRF, PIN session, task-bound `expected_task_id`, and `confirm_workspace_write = true`.

### Security
- Preserved `allow_paid = false` across tracked configurations (`config/providers.toml`, `config/system.toml`); `xai_grok` and `grok_build` remain disabled placeholders.
- Restricted `AntigravityG082Adapter` to fail-closed `POLICY_BLOCK` by default pending OS-level process/filesystem isolation (Phase 3.5+).
- Verified 0 real API keys, tokens, PINs, or private keys in both working tree and commit history (synthetic redaction test fixtures only).

### Tests
- **Full Staging Regression Suite (40 test modules):** `422 / 422 PASSED` (`0 FAILED`, `0 ERROR`, `0 SKIPPED`, including live local Ollama `qwen3:4b-instruct-2507-q4_K_M` checks).
- **Offline CI Mode:** `421 / 421 PASSED` (`0 FAILED`).
- **Static Architecture Audit:** 67 Python modules in `src/duru/`, `0` third-party runtime imports, `0` `duru.core` internal imports, `0` circular dependencies.

---

## [0.5.1-phase5.1] - 2026-12-02

### Added
- **Pre-Update Backup & Safe Update:** Local pre-update archive with SHA-256 manifest before staging promotion.
- **NVIDIA Model & Limit Configuration:** Default model updated to `nvidia/nemotron-3.5-lightning-30b-a3b` with fallback models `["nvidia/nemotron-3-ultra-550b-a55b", "mistralai/mistral-large-4-1t-a52b"]` and configurable timeout/retry limits.
- **Safe Verification at Tool Round Limit:** Safe evidence verification on `max_tool_rounds` ceiling with `HandoffPacket` transfer when required artifacts are missing.
- **Health vs. Readiness Separation:** Separated `health_status` from `readiness` and added `AUTH_BLOCKED` recovery after key refresh.
- **Tests:** `tests/test_phase5_1_stability.py` verified at 49/49 passing tests.

## [0.4.1-phase4.1] - 2026-12-01

### Added
- ChatGPT Desktop / Codex local plugin package (`plugins/chatgpt/`).
- Live acceptance suite (`scripts/run_phase4_1_acceptance.py`, `tests/test_phase4_1_acceptance.py`, 39/39 tests).

### Security
- Prevented unreadable files from passing secret scanning or file existence verification in `verifier.py`.
- Hardened MCP `stdio` UTF-8 handling and protocol version negotiation.

## [0.4.0-phase4] - 2026-12-01

### Added
- Core approval and cancellation states (`TaskStatus.NEEDS_APPROVAL`, `TaskStatus.CANCELLED`) and `DuruRuntime` single-instance lock.
- MCP bridge layer (`DuruMcpServer`, 8 tools, `stdio` + `127.0.0.1:8766` HTTP).
- Local web management dashboard (`127.0.0.1:8765`, CSRF/CSP protected).
- Windows management scripts (`start_duru.ps1`, `status_duru.ps1`, `stop_duru.ps1`).
- `tests/test_phase4_mcp_dashboard.py` (34/34 tests).

## [0.3.0-phase3] - 2026-12-01

### Added
- Core safety and execution controls (`process_manager`, `rate_limiter`, symlink/junction locking guards).
- Provider adapters (`antigravity_cli`, `nvidia_nim`, passive ToS-restricted placeholders).
- `tests/test_phase3_providers.py` (24/24 tests).

## [0.2.0-phase2] - 2026-12-01

### Added
- Zero-dependency Python project definition (`pyproject.toml`, `config/providers.toml`).
- Modular core and provider layers.
- Isolated mock-provider test suite (14/14 tests).

## [0.1.0-phase1] - 2026-12-01

### Added
- Initial modular project layout, root documentation (`README.md`, `AGENTS.md`, `ROADMAP.md`, `CHANGELOG.md`, `.gitignore`), and Phase 1 technical reports.
