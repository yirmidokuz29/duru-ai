"""Sahte (Mock) sağlayıcı adaptörleri.

Amaç:
    Gerçek hesaplar, OAuth tokenları veya harici API çağrıları kullanmadan
    Duru.ai çekirdeğinin tüm failover, kota, yetkilendirme, dosya koruma,
    handoff ve doğrulama senaryolarını deterministik biçimde test etmek.

Çalışma Biçimi:
    `ScriptedAction` listesi üzerinden her çağrıda çalışma alanına dosya
    yazabilir, kısmi adım tamamlayabilir, hata üretebilir veya `HandoffPacket`
    bilgilerini okuyarak kalan adımları tamamlayabilir.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from duru.core.errors import ErrorCategory
from duru.core.models import HandoffPacket, TaskEnvelope

from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult


@dataclass(slots=True)
class ScriptedAction:
    """Sahte sağlayıcının tek bir yürütme çağrısında sergileyeceği davranış."""

    succeeded: bool = True
    summary: str = "Görev adımı tamamlandı."
    files_to_write: dict[str, str] = field(default_factory=dict)
    completed_steps: list[str] = field(default_factory=list)
    remaining_steps: list[str] = field(default_factory=list)
    error_category: ErrorCategory | None = None
    error_message: str = ""
    status_code: int | None = None
    retry_after_seconds: float | None = None
    raw_output: str = ""
    preserve_existing_files: bool = True
    on_execute: Callable[[TaskEnvelope, HandoffPacket | None, Path], None] | None = None


class MockProvider(ProviderAdapter):
    """Testler için programlanabilir sahte sağlayıcı adaptörü."""

    def __init__(
        self,
        provider_id: str,
        *,
        display_name: str | None = None,
        cost_tier: Literal["subscription", "free_tier", "paid_api"] = "free_tier",
        healthy: bool = True,
        actions: list[ScriptedAction] | None = None,
    ) -> None:
        self.provider_id = provider_id
        self.display_name = display_name or provider_id
        self._cost_tier: Literal["subscription", "free_tier", "paid_api"] = cost_tier
        self._healthy = healthy
        self._actions: list[ScriptedAction] = list(actions or [ScriptedAction()])
        self.calls: list[dict[str, object]] = []
        self.received_handoffs: list[HandoffPacket | None] = []

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            can_edit_files=True,
            can_run_commands=True,
            supports_streaming=False,
            cost_tier=self._cost_tier,
            rpm_limit=40 if self._cost_tier == "free_tier" else None,
        )

    def health_check(self) -> bool:
        return self._healthy

    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
    ) -> ProviderExecutionResult:
        index = min(len(self.calls), len(self._actions) - 1)
        action = self._actions[index]
        self.received_handoffs.append(handoff)
        self.calls.append(
            {
                "task_id": envelope.task_id,
                "had_handoff": handoff is not None,
                "handoff_version": handoff.handoff_version if handoff else None,
                "action_index": index,
            }
        )

        workspace_dir.mkdir(parents=True, exist_ok=True)
        touched: list[str] = []
        for rel_path, content in action.files_to_write.items():
            target = workspace_dir / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            if action.preserve_existing_files and target.exists():
                existing = target.read_text(encoding="utf-8")
                if content not in existing:
                    target.write_text(existing + "\n" + content, encoding="utf-8")
            else:
                target.write_text(content, encoding="utf-8")
            touched.append(rel_path)

        if action.on_execute is not None:
            action.on_execute(envelope, handoff, workspace_dir)

        return ProviderExecutionResult(
            succeeded=action.succeeded,
            summary=action.summary,
            completed_steps=list(action.completed_steps),
            remaining_steps=list(action.remaining_steps),
            touched_files=touched,
            error_category=action.error_category,
            error_message=action.error_message,
            status_code=action.status_code,
            retry_after_seconds=action.retry_after_seconds,
            raw_output=action.raw_output,
        )
