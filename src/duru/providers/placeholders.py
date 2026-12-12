"""Canlı sağlayıcı adaptörleri için pasif yer tutucu sınıflar.

Amaç:
    Tek geçerli görev zincirindeki (Antigravity G082 -> NVIDIA NIM -> Ollama)
    sağlayıcıların eklenti sözleşmesini canlı ağ veya yerel süreç çağrısı
    yapmadan hazır tutmak.

Çalışma Biçimi:
    Her yer tutucu `ProviderAdapter` arayüzünü uygular ve canlı adaptör
    bağlanana kadar güvenli biçimde pasif kalır (`health_check() == False`).
"""

from __future__ import annotations

from pathlib import Path

from duru.core.errors import ErrorCategory
from duru.core.models import HandoffPacket, TaskEnvelope

from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult


class _PassivePlaceholder(ProviderAdapter):
    """Canlı çağrı yapmayan pasif temel adaptör."""

    def __init__(self, provider_id: str, display_name: str, cost_tier: str) -> None:
        self.provider_id = provider_id
        self.display_name = display_name
        self._cost_tier = cost_tier

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(cost_tier=self._cost_tier)  # type: ignore[arg-type]

    def health_check(self) -> bool:
        return False

    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
    ) -> ProviderExecutionResult:
        _ = (envelope, handoff, workspace_dir)
        return ProviderExecutionResult(
            succeeded=False,
            error_category=ErrorCategory.POLICY_BLOCK,
            error_message=f"{self.display_name} adaptörü henüz bağlanmadı (pasif yer tutucu).",
        )


class AntigravityG082Placeholder(_PassivePlaceholder):
    def __init__(self) -> None:
        super().__init__("antigravity_g082", "Antigravity G082 Pro", "subscription")


class NvidiaNimPlaceholder(_PassivePlaceholder):
    def __init__(self) -> None:
        super().__init__("nvidia_nim", "NVIDIA API", "free_tier")


class OllamaLocalPlaceholder(_PassivePlaceholder):
    def __init__(self) -> None:
        super().__init__("ollama_local", "Ollama Yerel Model", "free_tier")
