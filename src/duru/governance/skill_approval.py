"""Faz 3.4.6.1.2 — Trusted Authenticated User Skill Approval & Windows DPAPI Key Management
(`duru.governance.skill_approval`).

Amaç:
    - Windows DPAPI (`ctypes` CryptProtectData / CryptUnprotectData) ile kullanıcı
      kapsamlı, kalıcı 256-bit kriptografik anahtar yönetimi (`DpapiKeyProvider`).
    - Alan ayrımlı (domain-separated) HMAC-SHA256 mühürleme:
      `DOMAIN_APPROVAL_RECORD`, `DOMAIN_REGISTRY_RECORD`,
      `DOMAIN_REGISTRY_HEAD`, `DOMAIN_REPLAY_STORE`.
    - Kalıcı ve sınırlı büyümeli replay koruması (`replay_store_path`).
    - Etkileşimli yetkili kullanıcı oturumu (`AuthenticatedUserSession`) + CSRF +
      tek kullanımlık `request_id` doğrulaması.
    - Sentetik test onaylarının normal çalışma zamanında reddedilmesi.

    Güvenlik Sınırı Notu:
    Windows DPAPI aynı Windows kullanıcı hesabındaki bağımsız kötü niyetli
    süreçlere veya OS yöneticisine karşı mutlak donanım izolasyonu sağlamaz.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import PermissionLevel, utc_now_iso
from duru.governance.audit import AuditLogger
from duru.governance.redaction import redact_object
from duru.governance.skill_security_gate import SECURITY_POLICY_VERSION

ALLOWED_INTERACTIVE_ORIGINS: frozenset[str] = frozenset({"local_dashboard", "local_cli"})
FORBIDDEN_APPROVAL_ORIGINS: frozenset[str] = frozenset(
    {"mcp_automation", "model", "provider", "skill", "manifest", "unknown", ""}
)

# Alan ayrımlı HMAC-SHA256 önekleri (cross-domain MAC reuse engelleme)
DOMAIN_APPROVAL_RECORD: str = "DURU_SKILL_APPROVAL_V2"
DOMAIN_REGISTRY_RECORD: str = "DURU_SKILL_REGISTRY_V2"
DOMAIN_REGISTRY_HEAD: str = "DURU_SKILL_REGISTRY_HEAD_V2"
DOMAIN_REPLAY_STORE: str = "DURU_APPROVAL_REPLAY_V2"

_KEY_BYTES_LEN: int = 32  # 256-bit


class TrustedApprovalError(DuruError):
    """Yetkili kullanıcı onayı veya oturum doğrulama hatası."""


class DpapiKeyError(DuruError):
    """Windows DPAPI anahtar oluşturma, yükleme veya çözme hatası (fail-closed)."""


def _local_app_data_root() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if base and base.strip():
        return Path(base)
    return Path.home() / "AppData" / "Local"


def default_staging_key_path() -> Path:
    """Staging ortamı için workspace dışı DPAPI anahtar konumu."""
    return _local_app_data_root() / "DuruAI" / "staging" / "trusted_key.dpapi"


def default_production_key_path() -> Path:
    """Üretim ortamı için staging'den kesinlikle ayrı DPAPI anahtar konumu."""
    return _local_app_data_root() / "DuruAI" / "production" / "trusted_key.dpapi"


def default_staging_head_path() -> Path:
    """Staging ortamı için Registry dışında ayrı revizyon referans konumu."""
    return _local_app_data_root() / "DuruAI" / "staging" / "registry_head.json"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _dpapi_protect(plaintext: bytes, *, description: str = "DuruAI Trusted Key") -> bytes:
    """Windows DPAPI CryptProtectData (kullanıcı kapsamlı, dwFlags=0)."""
    if sys.platform != "win32":
        raise DpapiKeyError("Windows DPAPI bu platformda kullanılamıyor (güvensiz fallback yasak).")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    in_blob = _DATA_BLOB(len(plaintext), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_byte)))
    out_blob = _DATA_BLOB()

    # dwFlags = 0 -> CRYPTPROTECT_UI_FORBIDDEN (0x1) opsiyonel, LOCAL_MACHINE (0x4) ASLA kullanılmaz.
    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        ctypes.c_wchar_p(description),
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise DpapiKeyError(f"CryptProtectData başarısız (err={ctypes.GetLastError()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    """Windows DPAPI CryptUnprotectData (kullanıcı kapsamlı)."""
    if sys.platform != "win32":
        raise DpapiKeyError("Windows DPAPI bu platformda kullanılamıyor (güvensiz fallback yasak).")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    in_blob = _DATA_BLOB(len(ciphertext), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_byte)))
    out_blob = _DATA_BLOB()

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise DpapiKeyError(f"CryptUnprotectData başarısız veya veri bozuk (err={ctypes.GetLastError()}).")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


@dataclass(frozen=True)
class KeyMetadata:
    """Anahtar kimliği ve sürüm bilgisi (ham anahtar baytlarını içermez)."""

    key_id: str
    key_version: int
    environment: str
    created_at: str


class DpapiKeyProvider:
    """Windows DPAPI tabanlı kullanıcı kapsamlı 256-bit kalıcı anahtar yöneticisi."""

    def __init__(
        self,
        key_path: Path | None = None,
        *,
        environment: str = "staging",
        audit_logger: AuditLogger | None = None,
        _force_dpapi_failure: bool = False,
    ) -> None:
        if environment not in {"staging", "production"}:
            raise DpapiKeyError(f"Geçersiz anahtar ortamı: {environment!r}")
        self._environment = environment
        self._key_path = (
            key_path.resolve()
            if key_path is not None
            else (default_staging_key_path() if environment == "staging" else default_production_key_path())
        )
        self._audit = audit_logger
        self._force_dpapi_failure = _force_dpapi_failure
        self._lock = threading.RLock()

    @property
    def key_path(self) -> Path:
        return self._key_path

    @property
    def environment(self) -> str:
        return self._environment

    def __repr__(self) -> str:
        return f"DpapiKeyProvider(environment={self._environment!r}, key_path={str(self._key_path)!r})"

    def _log(self, event: str, details: dict[str, Any]) -> None:
        if self._audit is not None:
            self._audit.log(event, details=dict(redact_object(details)))

    def _write_key_envelope(self, raw_key: bytes, meta: KeyMetadata) -> None:
        if self._force_dpapi_failure:
            raise DpapiKeyError("DPAPI hatası simüle edildi (güvensiz fallback yasak).")
        protected = _dpapi_protect(raw_key, description=f"DuruAI-{meta.environment}-{meta.key_id}")
        envelope = {
            "schema_version": "1.0",
            "environment": meta.environment,
            "key_id": meta.key_id,
            "key_version": meta.key_version,
            "created_at": meta.created_at,
            "dpapi_blob_b64": base64.b64encode(protected).decode("ascii"),
        }
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._key_path.with_suffix(self._key_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(envelope, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp_path, self._key_path)

    def load_key(self) -> tuple[bytes, KeyMetadata]:
        """Mevcut DPAPI anahtarını yükler; yoksa veya bozuksa fail-closed hata verir."""
        with self._lock:
            if self._force_dpapi_failure:
                raise DpapiKeyError("DPAPI hatası simüle edildi (fail-closed).")
            if not self._key_path.is_file():
                raise DpapiKeyError(f"DPAPI anahtar dosyası bulunamadı (fail-closed): {self._key_path}")
            try:
                data = json.loads(self._key_path.read_text(encoding="utf-8"))
                env = str(data["environment"])
                if env != self._environment:
                    raise DpapiKeyError(f"Anahtar ortam uyuşmazlığı: beklenen={self._environment!r}, dosya={env!r}")
                blob = base64.b64decode(str(data["dpapi_blob_b64"]), validate=True)
                meta = KeyMetadata(
                    key_id=str(data["key_id"]),
                    key_version=int(data["key_version"]),
                    environment=env,
                    created_at=str(data["created_at"]),
                )
            except DpapiKeyError:
                raise
            except Exception as exc:
                raise DpapiKeyError(f"Bozuk DPAPI anahtar zarfı: {exc}") from exc

            raw_key = _dpapi_unprotect(blob)
            if len(raw_key) != _KEY_BYTES_LEN:
                raise DpapiKeyError("Çözülen DPAPI anahtar uzunluğu geçersiz (256-bit bekleniyor).")
            return raw_key, meta

    def load_or_create_key(self) -> tuple[bytes, KeyMetadata]:
        """Anahtar varsa yükler, yoksa yeni 256-bit kullanıcı kapsamlı DPAPI anahtarı oluşturur."""
        with self._lock:
            if self._key_path.is_file():
                return self.load_key()
            raw_key = secrets.token_bytes(_KEY_BYTES_LEN)
            meta = KeyMetadata(
                key_id=f"duru-{self._environment}-key-{uuid.uuid4().hex[:12]}",
                key_version=1,
                environment=self._environment,
                created_at=utc_now_iso(),
            )
            self._write_key_envelope(raw_key, meta)
            self._log(
                "dpapi_key_created",
                {"key_id": meta.key_id, "key_version": meta.key_version, "environment": meta.environment},
            )
            return raw_key, meta

    def rotate_key(self) -> tuple[bytes, KeyMetadata]:
        """Anahtar yenileme sözleşmesi: yeni key_id ve artırılmış key_version üretir."""
        with self._lock:
            prev_ver = 0
            if self._key_path.is_file():
                try:
                    _, old_meta = self.load_key()
                    prev_ver = old_meta.key_version
                except DpapiKeyError:
                    prev_ver = 0
            raw_key = secrets.token_bytes(_KEY_BYTES_LEN)
            meta = KeyMetadata(
                key_id=f"duru-{self._environment}-key-{uuid.uuid4().hex[:12]}",
                key_version=prev_ver + 1,
                environment=self._environment,
                created_at=utc_now_iso(),
            )
            self._write_key_envelope(raw_key, meta)
            self._log(
                "dpapi_key_rotated",
                {"key_id": meta.key_id, "key_version": meta.key_version, "environment": meta.environment},
            )
            return raw_key, meta


@dataclass(frozen=True)
class AuthenticatedUserSession:
    """Etkileşimli, yetkili ve süresi sınırlı yerel kullanıcı oturumu."""

    session_id: str
    user_id: str
    origin: str  # Yalnızca "local_dashboard" | "local_cli"
    csrf_token: str
    issued_at_epoch: float
    expires_at_epoch: float


@dataclass(frozen=True)
class SkillApprovalRequest:
    """Onay talebi (tek başına kullanıcı onayı değildir)."""

    request_id: str
    skill_id: str
    version: str
    package_sha256: str
    assessment_audit_ref: str
    policy_version: str
    requested_permissions: tuple[PermissionLevel, ...]
    requested_tools: tuple[str, ...]
    workspace_key: str
    project_id: str | None
    created_at_epoch: float
    expires_at_epoch: float


@dataclass(frozen=True)
class SealedApprovalRecord:
    """Yetkili kullanıcı oturumuna, tek kullanımlık talebe ve HMAC mührüne bağlı onay kaydı."""

    approval_id: str
    request_id: str
    session_id: str
    approver_id: str
    origin: str
    skill_id: str
    version: str
    package_sha256: str
    assessment_audit_ref: str
    policy_version: str
    approved_permissions: tuple[PermissionLevel, ...]
    approved_tools: tuple[str, ...]
    workspace_key: str
    project_id: str | None
    approved_at: str
    expires_at_epoch: float | None
    record_mac: str
    is_synthetic_test: bool = False
    key_id: str = ""


class TrustedApprovalAuthority:
    """Etkileşimli kullanıcı oturumu doğrulamalı, DPAPI destekli ve kalıcı replay korumalı onay otoritesi."""

    def __init__(
        self,
        *,
        authorized_users: frozenset[str] = frozenset({"human-owner"}),
        signing_key: bytes | None = None,
        key_provider: DpapiKeyProvider | None = None,
        key_id: str | None = None,
        replay_store_path: Path | None = None,
        max_consumed_records: int = 10_000,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._authorized_users = frozenset(u.strip() for u in authorized_users if u.strip())
        self._audit = audit_logger
        self._lock = threading.RLock()
        self._key_provider = key_provider
        if key_provider is not None:
            raw_key, meta = key_provider.load_or_create_key()
            self._key = raw_key
            self._key_id = meta.key_id
            self._key_version = meta.key_version
        else:
            self._key = signing_key if signing_key is not None else secrets.token_bytes(_KEY_BYTES_LEN)
            self._key_id = key_id or f"ephemeral-{uuid.uuid4().hex[:8]}"
            self._key_version = 1

        self._replay_store_path = replay_store_path.resolve() if replay_store_path is not None else None
        self._max_consumed_records = max(100, int(max_consumed_records))
        self._sessions: dict[str, AuthenticatedUserSession] = {}
        self._requests: dict[str, SkillApprovalRequest] = {}
        self._consumed_requests: dict[str, float] = {}
        self._min_valid_request_epoch: float = 0.0
        self._revoked_approvals: set[str] = set()
        if self._replay_store_path is not None:
            self._load_replay_store()

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def key_version(self) -> int:
        return self._key_version

    def __repr__(self) -> str:
        return f"TrustedApprovalAuthority(key_id={self._key_id!r}, key_version={self._key_version})"

    def _log(self, event: str, details: dict[str, Any]) -> None:
        if self._audit is not None:
            self._audit.log(event, details=dict(redact_object(details)))

    def compute_domain_mac(self, domain: str, payload: dict[str, Any]) -> str:
        """Alan ayrımlı (domain-separated) deterministik kanonik HMAC-SHA256 üretir."""
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        msg = f"{domain}:".encode("utf-8") + canonical
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def verify_domain_mac(self, domain: str, payload: dict[str, Any], provided_mac: str) -> bool:
        expected = self.compute_domain_mac(domain, payload)
        return hmac.compare_digest(expected, provided_mac or "")

    def _load_replay_store(self) -> None:
        assert self._replay_store_path is not None
        if not self._replay_store_path.is_file():
            return
        try:
            raw = json.loads(self._replay_store_path.read_text(encoding="utf-8"))
            stored_mac = str(raw.get("store_mac", ""))
            body = {
                "schema_version": raw.get("schema_version"),
                "key_id": raw.get("key_id"),
                "min_valid_request_epoch": raw.get("min_valid_request_epoch", 0.0),
                "consumed_requests": raw.get("consumed_requests", {}),
                "revoked_approvals": raw.get("revoked_approvals", []),
            }
            if not self.verify_domain_mac(DOMAIN_REPLAY_STORE, body, stored_mac):
                raise TrustedApprovalError("Kalıcı replay deposu HMAC doğrulaması başarısız (fail-closed).")
            self._min_valid_request_epoch = float(body["min_valid_request_epoch"])
            self._consumed_requests = {str(k): float(v) for k, v in body["consumed_requests"].items()}
            self._revoked_approvals = {str(x) for x in body["revoked_approvals"]}
        except TrustedApprovalError:
            raise
        except Exception as exc:
            raise TrustedApprovalError(f"Kalıcı replay deposu bozuk (fail-closed): {exc}") from exc

    def _persist_replay_store(self) -> None:
        if self._replay_store_path is None:
            return
        # Kontrollü büyüme: sınır aşılırsa en eski kayıtları buda ve watermark yükselt
        if len(self._consumed_requests) > self._max_consumed_records:
            ordered = sorted(self._consumed_requests.items(), key=lambda kv: kv[1])
            cut = len(ordered) - self._max_consumed_records
            pruned = ordered[:cut]
            if pruned:
                self._min_valid_request_epoch = max(self._min_valid_request_epoch, pruned[-1][1])
            self._consumed_requests = dict(ordered[cut:])

        body = {
            "schema_version": "1.0",
            "key_id": self._key_id,
            "min_valid_request_epoch": self._min_valid_request_epoch,
            "consumed_requests": self._consumed_requests,
            "revoked_approvals": sorted(self._revoked_approvals),
        }
        store_mac = self.compute_domain_mac(DOMAIN_REPLAY_STORE, body)
        payload = {**body, "store_mac": store_mac}
        self._replay_store_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._replay_store_path.with_suffix(self._replay_store_path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._replay_store_path)

    def is_request_consumed(self, request_id: str) -> bool:
        with self._lock:
            return request_id in self._consumed_requests

    def _approval_mac_payload(
        self,
        *,
        approval_id: str,
        request_id: str,
        session_id: str,
        approver_id: str,
        origin: str,
        key_id: str,
        skill_id: str,
        version: str,
        package_sha256: str,
        assessment_audit_ref: str,
        policy_version: str,
        approved_permissions: tuple[PermissionLevel, ...],
        approved_tools: tuple[str, ...],
        workspace_key: str,
        project_id: str | None,
        approved_at: str,
        expires_at_epoch: float | None,
        is_synthetic_test: bool,
    ) -> dict[str, Any]:
        return {
            "approval_id": approval_id,
            "request_id": request_id,
            "session_id": session_id,
            "approver_id": approver_id,
            "origin": origin,
            "key_id": key_id,
            "skill_id": skill_id,
            "version": version,
            "package_sha256": package_sha256.lower(),
            "assessment_audit_ref": assessment_audit_ref,
            "policy_version": policy_version,
            "approved_permissions": sorted(p.value for p in approved_permissions),
            "approved_tools": sorted(approved_tools),
            "workspace_key": workspace_key,
            "project_id": project_id,
            "approved_at": approved_at,
            "expires_at_epoch": expires_at_epoch,
            "is_synthetic_test": is_synthetic_test,
        }

    def create_session(
        self,
        user_id: str,
        *,
        origin: str = "local_dashboard",
        ttl_seconds: float = 900.0,
        now_epoch: float | None = None,
    ) -> AuthenticatedUserSession:
        with self._lock:
            if user_id not in self._authorized_users:
                raise TrustedApprovalError(f"Yetkisiz kullanıcı oturumu reddedildi: {user_id!r}")
            if origin not in ALLOWED_INTERACTIVE_ORIGINS or origin in FORBIDDEN_APPROVAL_ORIGINS:
                raise TrustedApprovalError(f"Etkileşimli olmayan onay kaynağı reddedildi: {origin!r}")
            now = now_epoch if now_epoch is not None else time.time()
            sess = AuthenticatedUserSession(
                session_id=f"sess-{uuid.uuid4().hex[:12]}",
                user_id=user_id,
                origin=origin,
                csrf_token=secrets.token_hex(16),
                issued_at_epoch=now,
                expires_at_epoch=now + max(1.0, ttl_seconds),
            )
            self._sessions[sess.session_id] = sess
            self._log("approval_session_created", {"user_id": user_id, "origin": origin, "session_id": sess.session_id})
            return sess

    def get_session(self, session_id: str, *, now_epoch: float | None = None) -> AuthenticatedUserSession | None:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            now = now_epoch if now_epoch is not None else time.time()
            if now >= sess.expires_at_epoch:
                del self._sessions[session_id]
                return None
            return sess

    def invalidate_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def create_approval_request(
        self,
        *,
        skill_id: str,
        version: str,
        package_sha256: str,
        assessment_audit_ref: str,
        policy_version: str,
        requested_permissions: tuple[PermissionLevel, ...],
        requested_tools: tuple[str, ...],
        workspace_key: str,
        project_id: str | None = None,
        ttl_seconds: float = 600.0,
        now_epoch: float | None = None,
    ) -> SkillApprovalRequest:
        """Onay talebi oluşturur; tek başına onay yetkisi vermez."""
        with self._lock:
            now = now_epoch if now_epoch is not None else time.time()
            req = SkillApprovalRequest(
                request_id=f"req-{uuid.uuid4().hex[:12]}",
                skill_id=skill_id,
                version=version,
                package_sha256=package_sha256.lower(),
                assessment_audit_ref=assessment_audit_ref,
                policy_version=policy_version,
                requested_permissions=tuple(requested_permissions),
                requested_tools=tuple(requested_tools),
                workspace_key=workspace_key,
                project_id=project_id,
                created_at_epoch=now,
                expires_at_epoch=now + max(1.0, ttl_seconds),
            )
            self._requests[req.request_id] = req
            self._log("skill_approval_requested", {"request_id": req.request_id, "skill_id": skill_id, "version": version})
            return req

    def list_pending_requests(self, *, now_epoch: float | None = None) -> list[SkillApprovalRequest]:
        with self._lock:
            now = now_epoch if now_epoch is not None else time.time()
            return [
                req
                for req in self._requests.values()
                if req.request_id not in self._consumed_requests and now < req.expires_at_epoch
            ]

    def get_request(self, request_id: str) -> SkillApprovalRequest | None:
        with self._lock:
            return self._requests.get(request_id)

    def issue_approval(
        self,
        request_id: str,
        session: AuthenticatedUserSession,
        *,
        csrf_token: str,
        approved_permissions: tuple[PermissionLevel, ...] | None = None,
        approved_tools: tuple[str, ...] | None = None,
        expires_at_epoch: float | None = None,
        now_epoch: float | None = None,
    ) -> SealedApprovalRecord:
        """Yalnızca geçerli etkileşimli oturum + CSRF + tek kullanımlık taleple onay üretir."""
        with self._lock:
            now = now_epoch if now_epoch is not None else time.time()
            if request_id in self._consumed_requests:
                raise TrustedApprovalError("Onay talebi daha önce kullanılmış (replay engellendi).")
            req = self._requests.get(request_id)
            if req is None:
                raise TrustedApprovalError(f"Onay talebi bulunamadı: {request_id!r}")
            if req.created_at_epoch < self._min_valid_request_epoch:
                raise TrustedApprovalError("Onay talebi güvenlik zaman sınırından eski (replay koruması).")
            if now >= req.expires_at_epoch:
                raise TrustedApprovalError("Onay talebinin süresi dolmuş.")

            stored_sess = self._sessions.get(session.session_id)
            if stored_sess is None or stored_sess != session:
                raise TrustedApprovalError("Sahte veya kayıt dışı oturum reddedildi.")
            if now >= stored_sess.expires_at_epoch:
                raise TrustedApprovalError("Kullanıcı oturumunun süresi dolmuş.")
            if stored_sess.origin not in ALLOWED_INTERACTIVE_ORIGINS:
                raise TrustedApprovalError(f"Geçersiz onay kaynağı: {stored_sess.origin!r}")
            if not hmac.compare_digest(stored_sess.csrf_token, csrf_token or ""):
                raise TrustedApprovalError("CSRF doğrulaması başarısız.")

            final_perms = approved_permissions if approved_permissions is not None else req.requested_permissions
            final_tools = approved_tools if approved_tools is not None else req.requested_tools
            if not set(final_perms).issubset(set(req.requested_permissions)):
                raise TrustedApprovalError("Onaylanan izinler talep kapsamını aşamaz.")
            if not set(final_tools).issubset(set(req.requested_tools)):
                raise TrustedApprovalError("Onaylanan araçlar talep kapsamını aşamaz.")

            self._consumed_requests[request_id] = now
            self._persist_replay_store()

            approval_id = f"trust-appr-{uuid.uuid4().hex[:12]}"
            approved_at = utc_now_iso()
            mac = self.compute_domain_mac(
                DOMAIN_APPROVAL_RECORD,
                self._approval_mac_payload(
                    approval_id=approval_id,
                    request_id=req.request_id,
                    session_id=stored_sess.session_id,
                    approver_id=stored_sess.user_id,
                    origin=stored_sess.origin,
                    key_id=self._key_id,
                    skill_id=req.skill_id,
                    version=req.version,
                    package_sha256=req.package_sha256,
                    assessment_audit_ref=req.assessment_audit_ref,
                    policy_version=req.policy_version,
                    approved_permissions=final_perms,
                    approved_tools=final_tools,
                    workspace_key=req.workspace_key,
                    project_id=req.project_id,
                    approved_at=approved_at,
                    expires_at_epoch=expires_at_epoch,
                    is_synthetic_test=False,
                ),
            )
            record = SealedApprovalRecord(
                approval_id=approval_id,
                request_id=req.request_id,
                session_id=stored_sess.session_id,
                approver_id=stored_sess.user_id,
                origin=stored_sess.origin,
                skill_id=req.skill_id,
                version=req.version,
                package_sha256=req.package_sha256,
                assessment_audit_ref=req.assessment_audit_ref,
                policy_version=req.policy_version,
                approved_permissions=tuple(final_perms),
                approved_tools=tuple(final_tools),
                workspace_key=req.workspace_key,
                project_id=req.project_id,
                approved_at=approved_at,
                expires_at_epoch=expires_at_epoch,
                record_mac=mac,
                is_synthetic_test=False,
                key_id=self._key_id,
            )
            self._log(
                "skill_approval_issued",
                {"approval_id": approval_id, "skill_id": req.skill_id, "user_id": stored_sess.user_id, "key_id": self._key_id},
            )
            return record

    def revoke_approval(self, approval_id: str) -> None:
        with self._lock:
            self._revoked_approvals.add(approval_id)
            self._persist_replay_store()
            self._log("skill_approval_revoked", {"approval_id": approval_id})

    def verify_sealed_approval(
        self,
        record: SealedApprovalRecord,
        *,
        expected_workspace_key: str | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
        now_epoch: float | None = None,
        allow_synthetic: bool = False,
    ) -> tuple[bool, str]:
        return self.verify_user_approval_record(
            record,
            expected_workspace_key=expected_workspace_key,
            current_policy_version=current_policy_version,
            now_epoch=now_epoch,
            allow_synthetic=allow_synthetic,
        )

    def verify_user_approval_record(
        self,
        record: Any,
        *,
        expected_workspace_key: str | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
        now_epoch: float | None = None,
        allow_synthetic: bool = False,
    ) -> tuple[bool, str]:
        """Hem `SealedApprovalRecord` hem kalıcı `UserApprovalRecord` mührünü doğrular."""
        now = now_epoch if now_epoch is not None else time.time()
        if getattr(record, "is_synthetic_test", False) and not allow_synthetic:
            return False, "synthetic_approval_rejected_in_runtime"
        if getattr(record, "approval_id", "") in self._revoked_approvals:
            return False, "approval_revoked"
        record_mac = getattr(record, "record_mac", None)
        if not record_mac:
            return False, "missing_approval_mac"
        origin = getattr(record, "origin", None)
        if origin not in ALLOWED_INTERACTIVE_ORIGINS:
            return False, "invalid_approval_origin"
        rec_key_id = getattr(record, "key_id", None) or ""
        if rec_key_id != self._key_id:
            return False, "approval_key_id_mismatch"
        if getattr(record, "policy_version", "") != current_policy_version:
            return False, "policy_version_mismatch"
        rec_ws = getattr(record, "workspace_key", None) or ""
        if expected_workspace_key is not None and rec_ws != expected_workspace_key:
            return False, "workspace_scope_mismatch"
        exp = getattr(record, "expires_at_epoch", None)
        if exp is not None and now >= exp:
            return False, "approval_expired"
        payload = self._approval_mac_payload(
            approval_id=str(record.approval_id),
            request_id=str(getattr(record, "request_id", "") or ""),
            session_id=str(getattr(record, "session_id", "") or ""),
            approver_id=str(record.approver_id),
            origin=str(origin),
            key_id=rec_key_id,
            skill_id=str(record.skill_id),
            version=str(record.version),
            package_sha256=str(record.package_sha256),
            assessment_audit_ref=str(record.assessment_audit_ref),
            policy_version=str(record.policy_version),
            approved_permissions=tuple(record.approved_permissions),
            approved_tools=tuple(record.approved_tools),
            workspace_key=rec_ws,
            project_id=getattr(record, "project_id", None),
            approved_at=str(record.approved_at),
            expires_at_epoch=exp,
            is_synthetic_test=bool(getattr(record, "is_synthetic_test", False)),
        )
        if not self.verify_domain_mac(DOMAIN_APPROVAL_RECORD, payload, str(record_mac)):
            return False, "approval_integrity_mac_mismatch"
        return True, "ok"
