"""Centralized path management for Duru.ai (zero hardcoded host paths)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _default_project_root() -> Path:
    env_root = os.environ.get("DURU_PROJECT_ROOT", "").strip()
    if env_root:
        return Path(env_root).expanduser().resolve()
    # src/duru/core/paths.py -> parents[3] is project root
    return Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class DuruPaths:
    """Single source of truth for all Duru.ai workspace, config, resource, and runtime paths."""

    root: Path

    @classmethod
    def from_root(cls, root: Path | str | None = None) -> "DuruPaths":
        resolved = Path(root).expanduser().resolve() if root is not None else _default_project_root()
        return cls(root=resolved)

    @property
    def config_dir(self) -> Path:
        return self.root / "config"

    @property
    def providers_config(self) -> Path:
        return self.config_dir / "providers.toml"

    @property
    def system_config(self) -> Path:
        return self.config_dir / "system.toml"

    @property
    def resources_dir(self) -> Path:
        return self.root / "resources"

    @property
    def dashboard_resources_dir(self) -> Path:
        return self.resources_dir / "dashboard"

    @property
    def runtime_dir(self) -> Path:
        return self.root / "runtime"

    @property
    def memory_dir(self) -> Path:
        return self.runtime_dir / "memory"

    @property
    def tasks_dir(self) -> Path:
        return self.runtime_dir / "tasks"

    @property
    def logs_dir(self) -> Path:
        return self.runtime_dir / "logs"

    @property
    def state_db_path(self) -> Path:
        return self.memory_dir / "duru_state.db"

    @property
    def mcp_token_dpapi_path(self) -> Path:
        return self.memory_dir / "mcp_client_token.dpapi"

    @property
    def pid_file(self) -> Path:
        return self.memory_dir / "duru_runtime.pid"

    @property
    def ai_memory_root(self) -> Path | None:
        env_val = os.environ.get("DURU_AI_MEMORY_ROOT", "").strip()
        if env_val:
            return Path(env_val).expanduser().resolve()
        return None

    def ensure_runtime_dirs(self) -> None:
        self.memory_dir.mkdir(parents=True, exist_ok=True)
        self.tasks_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def ensure_dirs(self) -> None:
        """Backward-compatible alias for `ensure_runtime_dirs`."""
        self.ensure_runtime_dirs()
