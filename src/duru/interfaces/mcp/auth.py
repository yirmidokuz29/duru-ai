"""MCP istemci kimlik doğrulama ve DNS rebinding / loopback koruma modülü.

Amaç:
    Yerel MCP HTTP uç noktasına yalnızca yetkili istemcilerin ve yalnızca
    loopback (`127.0.0.1`, `localhost`, `[::1]`) adresleri üzerinden
    erişebilmesini sağlamak.

Çalışma Biçimi:
    - Token yalnızca `DURU_MCP_TOKEN` ortam değişkeninden veya
      `memory/mcp_client_token.txt` (ilk kurulumda `secrets.token_urlsafe(32)`)
      dosyasından okunur.
    - Sabit zamanlı karşılaştırma (`hmac.compare_digest`) kullanır.
    - Hiçbir hata mesajına, loga veya API yanıtına token değerini yazmaz.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import secrets
from pathlib import Path
from urllib.parse import urlsplit


def _is_loopback_hostname(hostname: str | None) -> bool:
    if not hostname:
        return False
    normalized = hostname.strip().strip("[]").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def is_loopback_host_header(host_header: str | None) -> bool:
    """`Host` başlığının yalnızca yerel loopback adresini gösterdiğini doğrular."""
    if not host_header:
        return False
    try:
        parsed = urlsplit(f"//{host_header.strip()}")
        _ = parsed.port
    except ValueError:
        return False
    return (
        parsed.username is None
        and parsed.password is None
        and not parsed.path
        and not parsed.query
        and not parsed.fragment
        and _is_loopback_hostname(parsed.hostname)
    )


def is_loopback_origin(origin_header: str | None) -> bool:
    """`Origin` veya `Referer` başlığının boş veya yalnızca loopback olduğunu doğrular."""
    if not origin_header:
        return True
    try:
        parsed = urlsplit(origin_header.strip())
        _ = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme in {"http", "https"}
        and parsed.username is None
        and parsed.password is None
        and _is_loopback_hostname(parsed.hostname)
    )


class McpAuthManager:
    """MCP istemci Bearer token doğrulayıcısı."""

    def __init__(self, token_file: Path, *, env_var: str = "DURU_MCP_TOKEN") -> None:
        self._token_file = token_file
        self._env_var = env_var

    def ensure_token(self) -> str:
        """Ortam değişkenindeki veya yerel token dosyasındaki Bearer tokenı döndürür."""
        env_tok = os.environ.get(self._env_var, "").strip()
        if env_tok:
            return env_tok
        if self._token_file.is_file():
            existing = self._token_file.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        self._token_file.parent.mkdir(parents=True, exist_ok=True)
        generated = secrets.token_urlsafe(32)
        self._token_file.write_text(generated + "\n", encoding="utf-8")
        return generated

    def verify_bearer(self, authorization_header: str | None) -> bool:
        """`Authorization: Bearer <token>` başlığını sabit zamanlı olarak doğrular."""
        if not authorization_header:
            return False
        scheme, _, candidate = authorization_header.strip().partition(" ")
        if scheme.lower() != "bearer" or not candidate:
            return False
        expected = self.ensure_token()
        return hmac.compare_digest(candidate.strip(), expected)
