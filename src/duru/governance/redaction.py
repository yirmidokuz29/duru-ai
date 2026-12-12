"""Sır maskeleme (Secret Redaction) modülü.

Amaç:
    Görev zarfları, HandoffPacket içerikleri, ortak proje hafızası, sonuç
    raporları ve denetim loglarına API anahtarları, OAuth tokenları veya
    parolaların sızmasını engellemek.

Çalışma Biçimi:
    Bilinen anahtar öneklerini (sk-, nvapi-, AIza, ghp_, ya29.) ve
    Authorization/Bearer/api_key/token/secret/password kalıplarını
    `<REDACTED>` ile değiştirir; sözlük ve listeleri özyinelemeli temizler.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED_TOKEN = "<REDACTED>"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)(?P<prefix>[\"']?authorization[\"']?\s*[:=]\s*)"
            r"(?P<quote>[\"']?)(?:(?:bearer|basic)\s+)?"
            r"[^\"'\s,;&}\]]+(?P=quote)"
        ),
        rf"\g<prefix>\g<quote>{REDACTED_TOKEN}\g<quote>",
    ),
    (
        re.compile(
            r"(?i)(?P<prefix>[\"']?(?:api[_-]?key|access[_-]?token|"
            r"refresh[_-]?token|id[_-]?token|client[_-]?secret|"
            r"secret|password|token)[\"']?\s*[:=]\s*)(?P<quote>[\"']?)"
            r"[^\"'\s,;&}\]]+(?P=quote)"
        ),
        rf"\g<prefix>\g<quote>{REDACTED_TOKEN}\g<quote>",
    ),
    (
        re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"),
        rf"\1 {REDACTED_TOKEN}",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(?:"
            r"sk-[A-Za-z0-9._-]{8,}|"
            r"nvapi-[A-Za-z0-9._-]{8,}|"
            r"AIza[A-Za-z0-9_-]{16,}|"
            r"gh[pousr]_[A-Za-z0-9_]{8,}|"
            r"github_pat_[A-Za-z0-9_]{8,}|"
            r"ya29\.[A-Za-z0-9._-]{10,}|"
            r"hf_[A-Za-z0-9_-]{8,}|"
            r"gsk_[A-Za-z0-9_-]{8,}"
            r")(?![A-Za-z0-9])"
        ),
        REDACTED_TOKEN,
    ),
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "secret",
        "client_secret",
        "password",
        "authorization",
    }
)


def redact_text(text: str) -> str:
    """Metin içindeki olası gizli anahtar ve token ifadelerini maskeler."""
    if not text:
        return text
    sanitized = text
    for pattern, replacement in _PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def redact_object(value: Any) -> Any:
    """Sözlük, liste ve demet yapılarını özyinelemeli olarak maskeler."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for key, item in value.items():
            key_str = str(key).strip().lower()
            if key_str in _SENSITIVE_KEY_NAMES and isinstance(item, str) and item:
                cleaned[key] = REDACTED_TOKEN
            else:
                cleaned[key] = redact_object(item)
        return cleaned
    if isinstance(value, list):
        return [redact_object(item) for item in value]
    if isinstance(value, tuple):
        return [redact_object(item) for item in value]
    return value
