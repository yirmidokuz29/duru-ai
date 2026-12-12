"""Ortak sağlayıcı adaptör arayüzü (`ProviderAdapter`).

Amaç:
    Gelecekte yeni yapay zekâ sağlayıcıları eklendiğinde çekirdek (`core/`)
    kodunu değiştirmeden eklenti olarak takılabilmesini sağlamak.

Çalışma Biçimi:
    Tüm canlı veya sahte sağlayıcı adaptörleri `ProviderAdapter` soyut sınıfını
    uygular; `capabilities()`, `health_check()` ve `execute(...)` yöntemlerini
    sağlar.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from duru.core.errors import ErrorCategory
from duru.core.models import HandoffPacket, TaskEnvelope


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    """Bir sağlayıcının teknik yetenek ve maliyet profili."""

    can_edit_files: bool = True
    can_run_commands: bool = True
    supports_streaming: bool = False
    cost_tier: Literal["subscription", "free_tier", "paid_api"] = "free_tier"
    rpm_limit: int | None = None


@dataclass(slots=True)
class ProviderExecutionResult:
    """Tek bir sağlayıcı yürütme denemesinin yapılandırılmış sonucu."""

    succeeded: bool
    summary: str = ""
    completed_steps: list[str] = field(default_factory=list)
    remaining_steps: list[str] = field(default_factory=list)
    touched_files: list[str] = field(default_factory=list)
    error_category: ErrorCategory | None = None
    error_message: str = ""
    status_code: int | None = None
    retry_after_seconds: float | None = None
    raw_output: str = ""
    tool_round_limit_reached: bool = False


class ProviderAdapter(ABC):
    """Tüm Duru.ai sağlayıcı eklentileri için ortak soyut temel sınıf."""

    provider_id: str
    display_name: str

    @abstractmethod
    def capabilities(self) -> ProviderCapabilities:
        """Sağlayıcının yeteneklerini döndürür."""

    @abstractmethod
    def health_check(self) -> bool:
        """Sağlayıcının erişilebilir olup olmadığını kontrol eder."""

    @abstractmethod
    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
    ) -> ProviderExecutionResult:
        """Verilen görevi (ve varsa devir paketini) izole çalışma alanında yürütür."""
