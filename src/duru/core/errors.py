"""Hata sınıflandırma ve çekirdek istisna tanımları.

Amaç:
    Kota aşımı, bağlantı kesintisi, yetkilendirme hatası, çalışma zamanı hatası,
    doğrulama hatası ve politika engellerini birbirinden ayırmak.

Çalışma Biçimi:
    HTTP durum kodu, süreç çıkış kodu ve hata metni analiz edilerek tek tip
    `ErrorCategory` değerine dönüştürülür; yönlendirici bu sınıfa göre
    yeniden deneme, devir (handoff) veya güvenli duruş (safe_halt) kararı verir.
"""

from __future__ import annotations

from enum import StrEnum


class ErrorCategory(StrEnum):
    """Sağlayıcı ve görev yürütme hatalarının standart kategorileri."""

    QUOTA_ERROR = "QUOTA_ERROR"
    CONNECTION_ERROR = "CONNECTION_ERROR"
    AUTH_ERROR = "AUTH_ERROR"
    PAYMENT_REQUIRED = "PAYMENT_REQUIRED"
    TIMEOUT_ERROR = "TIMEOUT_ERROR"
    RUNTIME_ERROR = "RUNTIME_ERROR"
    VERIFICATION_ERROR = "VERIFICATION_ERROR"
    POLICY_BLOCK = "POLICY_BLOCK"


class DuruError(Exception):
    """Duru.ai çekirdek modüllerinin taban istisnası."""


class ConfigValidationError(DuruError):
    """Geçersiz yapılandırma tespit edildiğinde fırlatılır."""


class DuplicateTaskExecutionError(DuruError):
    """Aynı görev aktifken veya tamamlanmışken ikinci kez çalıştırılmak istendiğinde fırlatılır."""


class WorkspaceLockConflictError(DuruError):
    """Aynı veya çakışan proje dizininde eşzamanlı görev kilidi çakışmasında fırlatılır."""


class ProtectedPathError(DuruError):
    """Korunan dizinlerden birine erişim/yazım talep edildiğinde fırlatılır."""


class WorkspaceBoundaryError(ProtectedPathError):
    """Çalışma alanı dışına çıkış, symlink, junction veya reparse point tespit edildiğinde fırlatılır."""


class LeaseLostError(DuruError):
    """İşçi görev üzerindeki aktif lease sahipliğini kaybettiğinde fırlatılır."""


class BudgetExhaustedError(DuruError):
    """Görev başına ortak deneme bütçesi tavanı dolduğunda fırlatılır."""


class ProviderError(DuruError):
    """Sağlayıcı yürütmesi sırasında oluşan sınıflandırılmış hata."""

    def __init__(
        self,
        category: ErrorCategory,
        message: str,
        *,
        status_code: int | None = None,
        retry_after_seconds: float | None = None,
        provider_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.category = category
        self.message = message
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds
        self.provider_id = provider_id


def classify_error(
    *,
    status_code: int | None = None,
    message: str = "",
    exit_code: int | None = None,
    explicit_category: ErrorCategory | None = None,
) -> ErrorCategory:
    """Ham hata verilerini standart `ErrorCategory` sınıfına dönüştürür."""
    if explicit_category is not None:
        return explicit_category

    text = (message or "").lower()

    if status_code == 402 or any(
        needle in text
        for needle in (
            "payment required",
            "insufficient credits",
            "billing required",
            "add credits",
            "paid tier required",
            "credit balance",
        )
    ):
        return ErrorCategory.PAYMENT_REQUIRED

    # Belirsiz "authentication failed or timed out" gibi bileşik mesajlarda,
    # açık 401/403 kodu yoksa önce "or timed out" zaman aşımı dalını ayır:
    if status_code not in (401, 403) and (
        "or timed out" in text
        or "auth check timed out" in text
        or "handshake timed out" in text
    ):
        return ErrorCategory.TIMEOUT_ERROR

    if status_code in (401, 403) or any(
        needle in text
        for needle in (
            "unauthorized",
            "unauthenticated",
            "invalid_api_key",
            "invalid api key",
            "authentication failed",
            "auth required",
            "not logged in",
            "login required",
            "expired session",
            "session expired",
            "token expired",
            "forbidden",
            "permission_denied",
        )
    ):
        return ErrorCategory.AUTH_ERROR

    if status_code == 429 or any(
        needle in text
        for needle in (
            "quota",
            "rate limit",
            "rate_limit",
            "too many requests",
            "resource_exhausted",
            "usage limit",
            "limit exceeded",
        )
    ):
        return ErrorCategory.QUOTA_ERROR

    if any(
        needle in text
        for needle in (
            "policy",
            "tos",
            "terms of service",
            "paid api",
            "manual_only",
            "prohibited",
        )
    ):
        return ErrorCategory.POLICY_BLOCK

    if status_code in (408, 504) or any(
        needle in text
        for needle in (
            "timed out",
            "timeout",
            "deadline_exceeded",
            "deadline exceeded",
        )
    ):
        return ErrorCategory.TIMEOUT_ERROR

    if status_code in (502, 503) or any(
        needle in text
        for needle in (
            "connection",
            "network",
            "dns",
            "unreachable",
            "reset by peer",
            "econnrefused",
            "degraded function",
            "temporarily unavailable",
            "unavailable",
        )
    ):
        return ErrorCategory.CONNECTION_ERROR

    if "verification" in text or "test failed" in text:
        return ErrorCategory.VERIFICATION_ERROR

    _ = exit_code  # İleride çıkış koduna özel eşleştirmeler için ayrılmıştır.
    return ErrorCategory.RUNTIME_ERROR
