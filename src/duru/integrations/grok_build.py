"""Future Grok Build platform integration placeholder.

Layer boundary (DEPENDENCY_MAP.md):
- Allowed imports: `duru.core`, `duru.governance`, `duru.execution` ONLY.
- Forbidden imports: `duru.interfaces`, `duru.operations`, `duru.providers`, `duru.data`, `duru.intelligence`.
"""

from __future__ import annotations

from dataclasses import dataclass

from duru.core.errors import DuruError


@dataclass(frozen=True)
class GrokBuildConfig:
    enabled: bool = False
    allow_paid: bool = False


class GrokBuildIntegration:
    """Stub for future Grok Build integration (separate from xai_grok model adapter)."""

    def __init__(self, config: GrokBuildConfig | None = None) -> None:
        self.config = config or GrokBuildConfig()

    def is_available(self) -> bool:
        return False

    def ensure_enabled(self) -> None:
        raise DuruError("Grok Build integration is not active yet.")
