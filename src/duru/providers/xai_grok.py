"""Future xAI Grok model adapter placeholder.

Policy (Faz 1.10 / Faz 2.3):
- Grok Build application is prioritized.
- Paid API access is NOT assumed (`allow_paid = False` by default).
- No live network or paid API calls are performed by this stub.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import HandoffPacket, TaskEnvelope
from duru.providers.base import ProviderAdapter, ProviderExecutionResult


class XaiGrokAdapter(ProviderAdapter):
    """Inactive placeholder adapter for future xAI Grok integration."""

    provider_id = "xai_grok"

    def __init__(self, *, allow_paid: bool = False, model: str = "grok-code-fast") -> None:
        self.allow_paid = bool(allow_paid)
        self.model = model

    def capabilities(self) -> dict[str, Any]:
        return {"provider_id": self.provider_id, "enabled": False, "allow_paid": self.allow_paid}

    def health_check(self) -> bool:
        return False

    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
        **kwargs: Any,
    ) -> ProviderExecutionResult:
        raise DuruError(
            "xai_grok is disabled (allow_paid=False). No paid API calls are permitted."
        )
