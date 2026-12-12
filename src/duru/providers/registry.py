"""Yapılandırılabilir sağlayıcı kayıt ve sıralama modülü.

Amaç:
    Sağlayıcı öncelik sırasını çekirdek koda sabitlemeden `SystemConfig`
    (`config/providers.toml`) üzerinden yönetmek ve yeni sağlayıcıların
    dinamik olarak kaydedilmesine imkân tanımak.

Çalışma Biçimi:
    Kayıtlı adaptörleri `SystemConfig.ordered_providers()` öncelik sırasına göre
    filtreler (`enabled`, `manual_only`, `tos_verified`, `allow_paid`).
"""

from __future__ import annotations

from duru.core.config import ProviderConfigEntry, SystemConfig

from duru.providers.base import ProviderAdapter


class ProviderRegistry:
    """Sağlayıcı adaptörlerini kaydeder ve yapılandırma önceliğine göre sunar."""

    def __init__(self) -> None:
        self._adapters: dict[str, ProviderAdapter] = {}

    @classmethod
    def from_config(cls, config: SystemConfig) -> ProviderRegistry:
        from .antigravity_cli import AntigravityG082Adapter
        from .nvidia_nim import NvidiaNimAdapter
        from .ollama_local import OllamaLocalAdapter

        registry = cls()
        agy = config.get_provider("antigravity_g082")
        registry.register(AntigravityG082Adapter(
            model=agy.model if agy else None,
            timeout_seconds=agy.timeout_seconds if agy else 300,
            expected_account_label=(agy.expected_account_label if agy else None) or "G082 Pro",
        ))
        registry.register(NvidiaNimAdapter.from_config(config.get_provider("nvidia_nim")))
        registry.register(OllamaLocalAdapter.from_config(config.get_provider("ollama_local")))
        return registry

    def register(self, adapter: ProviderAdapter) -> None:
        """Görev zincirinde izin verilen bir sağlayıcı adaptörünü kimliğiyle kaydeder."""
        from duru.core.config import EXCLUDED_CHAIN_PROVIDER_IDS, REMOVED_PROVIDER_IDS

        if adapter.provider_id in REMOVED_PROVIDER_IDS:
            raise ValueError(f"Kaldırılmış sağlayıcı kaydedilemez: {adapter.provider_id}")
        if adapter.provider_id in EXCLUDED_CHAIN_PROVIDER_IDS:
            raise ValueError(
                f"Görev zinciri dışındaki sağlayıcı kaydedilemez: {adapter.provider_id}"
            )
        self._adapters[adapter.provider_id] = adapter

    def get(self, provider_id: str) -> ProviderAdapter | None:
        """Kimliğe göre adaptörü döndürür."""
        return self._adapters.get(provider_id)

    def registered_ids(self) -> list[str]:
        """Kayıtlı tüm adaptör kimliklerini döndürür."""
        return list(self._adapters.keys())

    def iter_eligible(
        self,
        config: SystemConfig,
        *,
        allow_paid: bool,
    ) -> list[tuple[ProviderConfigEntry, ProviderAdapter]]:
        """Yapılandırmadaki öncelik sırasına göre uygun `(ayar, adaptör)` çiftlerini döndürür."""
        effective_allow_paid = config.allow_paid and allow_paid
        eligible: list[tuple[ProviderConfigEntry, ProviderAdapter]] = []
        for entry in config.ordered_providers():
            if not entry.is_auto_eligible(allow_paid=effective_allow_paid):
                continue
            adapter = self._adapters.get(entry.id)
            if adapter is not None:
                eligible.append((entry, adapter))
        return eligible
