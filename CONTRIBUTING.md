# Contributing to Duru.ai

Thank you for your interest in contributing to **Duru.ai**! This document outlines the architecture rules, security policies, and testing standards required for all contributions.

## Guiding Principles

1. **Zero External Runtime Dependencies:**
   - Duru.ai targets **Python 3.11+** using only the Python standard library (`pyproject.toml` keeps `dependencies = []`).
   - Do not introduce third-party runtime packages without an explicit architectural RFC and maintainer approval.
2. **Strict 9-Module Layered Architecture (`src/duru/`):**
   - `duru.core` has **zero** imports from any other `duru.*` package.
   - `duru.governance` and `duru.integrations` depend only on `duru.core`.
   - `duru.data`, `duru.intelligence`, and `duru.providers` depend only on lower layers (`core`, `governance`, and `data` where applicable).
   - `duru.execution` orchestrates `core`, `data`, `governance`, `intelligence`, and `providers`.
   - `duru.interfaces` (MCP & Dashboard) connects user/agent interfaces to `core`, `execution`, `governance`, and `providers`.
   - `duru.operations` is the Composition Root (`DuruRuntime`).
   - **Zero circular dependencies** across packages are permitted.
3. **Security & Policy Invariants (Non-Negotiable):**
   - Keep `allow_paid = false` by default in all tracked configurations and tests.
   - Never bypass `WorkspaceToolGateway -> ToolRegistry -> ToolPermissionEnforcer -> ControlledWorkspaceToolExecutor`.
   - Never bind local HTTP/MCP/Dashboard servers to `0.0.0.0`; enforce `127.0.0.1` loopback.
   - Never commit real API keys, tokens, PINs, `.env` files, DPAPI blobs, runtime SQLite databases, personal paths, or `AI-Memory` contents.
   - Never copy code from AGPL or license-incompatible repositories. All contributions must be clean-room implementations compatible with **Apache License 2.0**.

## Setting Up Your Local Environment

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/yirmidokuz29/duru-ai.git
   cd duru-ai
   ```
2. Verify Python `3.11+` is installed:
   ```bash
   python --version
   ```
3. (Optional) Create local overrides in `config/system.local.toml` (automatically ignored by `.gitignore`) or set environment variables (`DURU_PROJECT_ROOT`, `DURU_AI_MEMORY_ROOT`, `NVIDIA_NIM_API_KEY`). Never commit local overrides or keys.

## Running the Regression Test Suite

All tests run in isolated temporary directories (`tempfile.TemporaryDirectory`) and require no third-party test runners.

### Windows (PowerShell)
```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
python -m unittest discover -s tests -t . -v
```

### Linux / macOS (Bash)
```bash
PYTHONPATH="$PWD/src:$PWD" python3 -m unittest discover -s tests -t . -v
```

> **Note:** Live local Ollama integration tests require a running local Ollama instance (`http://127.0.0.1:11434`) with the configured model (`qwen3:4b-instruct-2507-q4_K_M`). Mock and unit tests run completely offline.

## Adding a New Provider Adapter

Duru.ai is provider-independent. To propose a new provider:

1. Implement `ProviderAdapter` from `src/duru/providers/base.py` inside a new module under `src/duru/providers/`.
2. Do not hardcode provider priority in `src/duru/core/` or `src/duru/execution/`; register providers via `ProviderRegistry` and `config/providers.toml`.
3. Route any workspace file tools strictly through `WorkspaceToolGateway`.
4. Ensure secrets are read exclusively from environment variables or OS credential storage and masked via `duru.governance.redaction`.
5. Add comprehensive unit and failover tests using mock HTTP/subprocess transports in `tests/`.

> **Note on Paid / Future Providers (e.g., xAI Grok):** Paid API providers remain disabled by default (`enabled = false`, `manual_only = true`, `allow_paid = false`) until explicit user opt-in and ToS/cost guardrails are approved.

## Pull Request Process

1. Create a descriptive feature or fix branch from `main` (e.g., `feat/provider-xyz`, `fix/path-guard-edge-case`, `docs/update-mcp-guide`).
2. Keep commits atomic and clear (Conventional Commits style: `feat:`, `fix:`, `docs:`, `test:`, `security:`, `chore:`).
3. Ensure every new module or behavior change includes unit/contract tests in `tests/`.
4. Update relevant documentation (`README.md`, `README.tr.md`, `CHANGELOG.md`, `ROADMAP.md`) when behavior or architecture changes.
5. Complete all items in the Pull Request template checklist before requesting review.

## Code of Conduct

Participation in this project is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing to Duru.ai, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
