"""Sağlayıcı bazlı devre kesici (Circuit Breaker) ve bekleme süresi (Cooldown) modülü.

Amaç:
    Kota veya geçici hata veren sağlayıcıların sonsuz döngüye girmesini
    engellemek, yapılandırılabilir bekleme süresi boyunca trafiği durdurmak ve
    yetkilendirme hatasında (`AUTH_ERROR`) sağlayıcıyı güvenli biçimde kilitlemek.

Çalışma Biçimi:
    Durumları SQLite `provider_states` tablosunda kalıcı tutar. Testlerde
    gerçek bekleme (`sleep`) olmadan zamanı simüle edebilmek için dışarıdan
    `clock` fonksiyonu alır.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from duru.core.errors import ErrorCategory
from duru.core.models import utc_now_iso
from duru.governance.redaction import redact_text
from duru.data.task_store import DatabaseHandle


class ProviderHealthStatus(StrEnum):
    """Sağlayıcının devre kesici durumu."""

    HEALTHY = "HEALTHY"
    COOLDOWN = "COOLDOWN"
    AUTH_BLOCKED = "AUTH_BLOCKED"


@dataclass(frozen=True, slots=True)
class ProviderStateRecord:
    """Bir sağlayıcının anlık devre kesici kaydı."""

    provider_id: str
    status: ProviderHealthStatus
    consecutive_failures: int
    cooldown_until: float | None
    last_error_category: ErrorCategory | None
    last_error_message: str | None


class CircuitBreaker:
    """Sağlayıcı sağlık durumu ve cooldown sürelerini yönetir."""

    def __init__(self, db: DatabaseHandle, *, clock: Callable[[], float]) -> None:
        self._db = db
        self._clock = clock

    def get_state(self, provider_id: str) -> ProviderStateRecord:
        """Sağlayıcının mevcut devre kesici durumunu döndürür."""
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM provider_states WHERE provider_id = ?",
                (provider_id,),
            ).fetchone()
        if row is None:
            return ProviderStateRecord(
                provider_id=provider_id,
                status=ProviderHealthStatus.HEALTHY,
                consecutive_failures=0,
                cooldown_until=None,
                last_error_category=None,
                last_error_message=None,
            )
        cat_raw = row["last_error_category"]
        return ProviderStateRecord(
            provider_id=row["provider_id"],
            status=ProviderHealthStatus(row["status"]),
            consecutive_failures=int(row["consecutive_failures"]),
            cooldown_until=float(row["cooldown_until"]) if row["cooldown_until"] is not None else None,
            last_error_category=ErrorCategory(cat_raw) if cat_raw else None,
            last_error_message=row["last_error_message"],
        )

    def is_available(self, provider_id: str) -> bool:
        """Sağlayıcının şu an çağrı almaya uygun olup olmadığını döndürür."""
        state = self.get_state(provider_id)
        if state.status == ProviderHealthStatus.AUTH_BLOCKED:
            return False
        if state.status == ProviderHealthStatus.COOLDOWN:
            now = self._clock()
            if state.cooldown_until is not None and now < state.cooldown_until:
                return False
            self.reset_provider(provider_id)
            return True
        return True

    def record_success(self, provider_id: str) -> None:
        """Başarılı yürütme sonrası sağlayıcıyı sağlıklı duruma döndürür."""
        self.reset_provider(provider_id)

    def record_failure(
        self,
        provider_id: str,
        *,
        category: ErrorCategory,
        message: str,
        cooldown_seconds: int,
        retry_after_seconds: float | None = None,
    ) -> ProviderStateRecord:
        """Hata kategorisine göre cooldown veya `AUTH_BLOCKED` durumu uygular."""
        current = self.get_state(provider_id)
        failures = current.consecutive_failures + 1
        safe_msg = redact_text(message)

        if category == ErrorCategory.AUTH_ERROR:
            new_status = ProviderHealthStatus.AUTH_BLOCKED
            cooldown_until = None
        else:
            new_status = ProviderHealthStatus.COOLDOWN
            wait_seconds = (
                retry_after_seconds
                if retry_after_seconds is not None and retry_after_seconds > 0
                else float(cooldown_seconds)
            )
            cooldown_until = self._clock() + max(0.0, wait_seconds)

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO provider_states (
                    provider_id, status, consecutive_failures, cooldown_until,
                    last_error_category, last_error_message, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider_id) DO UPDATE SET
                    status = excluded.status,
                    consecutive_failures = excluded.consecutive_failures,
                    cooldown_until = excluded.cooldown_until,
                    last_error_category = excluded.last_error_category,
                    last_error_message = excluded.last_error_message,
                    updated_at = excluded.updated_at
                """,
                (
                    provider_id,
                    new_status.value,
                    failures,
                    cooldown_until,
                    category.value,
                    safe_msg,
                    utc_now_iso(),
                ),
            )
            conn.execute("COMMIT")

        return ProviderStateRecord(
            provider_id=provider_id,
            status=new_status,
            consecutive_failures=failures,
            cooldown_until=cooldown_until,
            last_error_category=category,
            last_error_message=safe_msg,
        )

    def reset_provider(self, provider_id: str) -> None:
        """Sağlayıcı durumunu `HEALTHY` olarak sıfırlar."""
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO provider_states (
                    provider_id, status, consecutive_failures, cooldown_until,
                    last_error_category, last_error_message, updated_at
                ) VALUES (?, ?, 0, NULL, NULL, NULL, ?)
                ON CONFLICT(provider_id) DO UPDATE SET
                    status = excluded.status,
                    consecutive_failures = 0,
                    cooldown_until = NULL,
                    last_error_category = NULL,
                    last_error_message = NULL,
                    updated_at = excluded.updated_at
                """,
                (provider_id, ProviderHealthStatus.HEALTHY.value, utc_now_iso()),
            )
            conn.execute("COMMIT")
