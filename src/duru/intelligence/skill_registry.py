"""Faz 3.4.3 — Skill Registry & Lifecycle (`duru.intelligence.skill_registry`).

Amaç:
    Sağlayıcıdan bağımsız, güvenli, SemVer sürümlü, atomik kalıcı ve denetlenebilir
    Skill Registry ile 6 durumlu yaşam döngüsü yönetimini sağlamak.

    Bu modül:
    - Yalnızca güvenlik incelemesinden geçmiş ve yetkili kullanıcı tarafından açıkça
      onaylanmış Skill'leri kullanılabilir (`APPROVED`) kabul eder.
    - Registry kaydı tek başına görev veya araç yürütme yetkisi oluşturmaz
      (`execution_authority_granted=False`).
    - Yeni SQLite tablosu, dış ağ çağrısı veya uzak model çağrısı yapmaz.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterator

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from duru.core.errors import DuruError
from duru.core.models import PermissionLevel, utc_now_iso
from duru.core.skill_models import (
    SkillDependencySpec,
    SkillPackageManifest,
    parse_semver,
    satisfies_version_req,
)
from duru.governance.audit import AuditLogger
from duru.governance.redaction import redact_object, redact_text
from duru.governance.skill_approval import DOMAIN_REGISTRY_HEAD, DOMAIN_REGISTRY_RECORD
from duru.governance.skill_security_gate import (
    SECURITY_POLICY_VERSION,
    SkillQuarantineState,
    SkillSecurityAssessment,
)

# Merkezi yaşam döngüsü geçiş matrisi (REJECTED ve REVOKED kalıcı terminal durumlardır)
VALID_LIFECYCLE_TRANSITIONS: dict[SkillQuarantineState, frozenset[SkillQuarantineState]] = {
    SkillQuarantineState.QUARANTINED: frozenset(
        {SkillQuarantineState.PENDING_APPROVAL, SkillQuarantineState.REJECTED}
    ),
    SkillQuarantineState.PENDING_APPROVAL: frozenset(
        {SkillQuarantineState.APPROVED, SkillQuarantineState.REJECTED, SkillQuarantineState.QUARANTINED}
    ),
    SkillQuarantineState.APPROVED: frozenset(
        {SkillQuarantineState.DEPRECATED, SkillQuarantineState.REVOKED}
    ),
    SkillQuarantineState.DEPRECATED: frozenset(
        {SkillQuarantineState.APPROVED, SkillQuarantineState.REVOKED}
    ),
    SkillQuarantineState.REJECTED: frozenset(),
    SkillQuarantineState.REVOKED: frozenset(),
}

_FORBIDDEN_APPROVERS: frozenset[str] = frozenset(
    {"", "model", "llm", "provider", "skill", "manifest", "system-auto", "anonymous"}
)


class SkillRegistryError(DuruError):
    """Skill Registry genel hatası."""


class InvalidLifecycleTransitionError(SkillRegistryError):
    """Geçersiz yaşam döngüsü durum geçişi (fail-closed)."""


class SkillApprovalError(SkillRegistryError):
    """Geçersiz, sahte, süresi dolmuş veya uyuşmayan kullanıcı onayı hatası."""


class SkillVersionConflictError(SkillRegistryError):
    """Aynı skill_id + version için farklı package_sha256 veya yinelenen kayıt hatası."""


class SkillRegistryLockError(SkillRegistryError):
    """Single-Writer süreçler arası Registry kilidi alınamadığında fırlatılır."""


class InterProcessFileLock:
    """Windows (`msvcrt.locking`) / POSIX (`fcntl.flock`) süreçler arası dosya kilidi."""

    def __init__(self, lock_path: Path) -> None:
        self._lock_path = lock_path.resolve()
        self._fd: int | None = None
        self._refcount: int = 0

    def acquire(self, *, timeout_seconds: float = 2.0) -> None:
        if self._fd is not None:
            self._refcount += 1
            return
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self._lock_path), os.O_CREAT | os.O_RDWR)
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        while True:
            try:
                if sys.platform == "win32":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._fd = fd
                self._refcount = 1
                return
            except OSError as exc:
                if time.monotonic() >= deadline:
                    os.close(fd)
                    raise SkillRegistryLockError(
                        f"Registry Single-Writer kilidi başka bir süreç tarafından tutuluyor: {self._lock_path.name}"
                    ) from exc
                time.sleep(0.01)

    def release(self) -> None:
        if self._fd is None:
            return
        if self._refcount > 1:
            self._refcount -= 1
            return
        fd = self._fd
        self._fd = None
        self._refcount = 0
        try:
            if sys.platform == "win32":
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> InterProcessFileLock:
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


@dataclass(frozen=True)
class UserApprovalRecord:
    """Yetkili kullanıcıya, tam sürüme, hash'e ve politika sürümüne bağlı onay kaydı."""

    approval_id: str
    approver_id: str
    skill_id: str
    version: str
    package_sha256: str
    assessment_audit_ref: str
    policy_version: str
    approved_permissions: tuple[PermissionLevel, ...]
    approved_tools: tuple[str, ...]
    approved_at: str = field(default_factory=utc_now_iso)
    expires_at_epoch: float | None = None
    is_synthetic_test: bool = False
    record_mac: str | None = None
    key_id: str | None = None
    request_id: str | None = None
    session_id: str | None = None
    origin: str | None = None
    workspace_key: str | None = None
    project_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "approval_id": self.approval_id,
                    "approver_id": self.approver_id,
                    "skill_id": self.skill_id,
                    "version": self.version,
                    "package_sha256": self.package_sha256,
                    "assessment_audit_ref": self.assessment_audit_ref,
                    "policy_version": self.policy_version,
                    "approved_permissions": [p.value for p in self.approved_permissions],
                    "approved_tools": list(self.approved_tools),
                    "approved_at": self.approved_at,
                    "expires_at_epoch": self.expires_at_epoch,
                    "is_synthetic_test": self.is_synthetic_test,
                    "record_mac": self.record_mac,
                    "key_id": self.key_id,
                    "request_id": self.request_id,
                    "session_id": self.session_id,
                    "origin": self.origin,
                    "workspace_key": self.workspace_key,
                    "project_id": self.project_id,
                }
            )
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UserApprovalRecord:
        return cls(
            approval_id=str(data["approval_id"]),
            approver_id=str(data["approver_id"]),
            skill_id=str(data["skill_id"]),
            version=str(data["version"]),
            package_sha256=str(data["package_sha256"]),
            assessment_audit_ref=str(data["assessment_audit_ref"]),
            policy_version=str(data["policy_version"]),
            approved_permissions=tuple(PermissionLevel(p) for p in data.get("approved_permissions", [])),
            approved_tools=tuple(str(t) for t in data.get("approved_tools", [])),
            approved_at=str(data["approved_at"]),
            expires_at_epoch=data.get("expires_at_epoch"),
            is_synthetic_test=bool(data.get("is_synthetic_test", False)),
            record_mac=data.get("record_mac"),
            key_id=data.get("key_id"),
            request_id=data.get("request_id"),
            session_id=data.get("session_id"),
            origin=data.get("origin"),
            workspace_key=data.get("workspace_key"),
            project_id=data.get("project_id"),
        )


@dataclass(frozen=True)
class SkillRegistryEntry:
    """Değişmez Skill Registry kaydı (yürütme yetkisi oluşturmaz)."""

    entry_id: str
    skill_id: str
    version: str
    schema_version: str
    package_sha256: str
    source: str
    source_revision: str
    license: str
    state: SkillQuarantineState
    security_assessment_ref: str
    policy_version: str
    requested_permissions: tuple[PermissionLevel, ...]
    approved_permissions: tuple[PermissionLevel, ...]
    allowed_tools: tuple[str, ...]
    dependencies: tuple[SkillDependencySpec, ...]
    approval_record: UserApprovalRecord | None
    created_at: str
    updated_at: str
    approved_at: str | None
    revoked_at: str | None
    revocation_reason: str | None
    audit_ref: str
    package_dir: str | None = None
    transition_history: tuple[dict[str, Any], ...] = ()
    execution_authority_granted: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "execution_authority_granted", False)

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "entry_id": self.entry_id,
                    "skill_id": self.skill_id,
                    "version": self.version,
                    "schema_version": self.schema_version,
                    "package_sha256": self.package_sha256,
                    "source": self.source,
                    "source_revision": self.source_revision,
                    "license": self.license,
                    "state": self.state.value,
                    "security_assessment_ref": self.security_assessment_ref,
                    "policy_version": self.policy_version,
                    "requested_permissions": [p.value for p in self.requested_permissions],
                    "approved_permissions": [p.value for p in self.approved_permissions],
                    "allowed_tools": list(self.allowed_tools),
                    "dependencies": [{"skill_id": d.skill_id, "version_req": d.version_req} for d in self.dependencies],
                    "approval_record": self.approval_record.to_dict() if self.approval_record else None,
                    "created_at": self.created_at,
                    "updated_at": self.updated_at,
                    "approved_at": self.approved_at,
                    "revoked_at": self.revoked_at,
                    "revocation_reason": self.revocation_reason,
                    "audit_ref": self.audit_ref,
                    "package_dir": self.package_dir,
                    "transition_history": list(self.transition_history),
                    "execution_authority_granted": False,
                }
            )
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SkillRegistryEntry:
        return cls(
            entry_id=str(data["entry_id"]),
            skill_id=str(data["skill_id"]),
            version=str(data["version"]),
            schema_version=str(data["schema_version"]),
            package_sha256=str(data["package_sha256"]),
            source=str(data["source"]),
            source_revision=str(data["source_revision"]),
            license=str(data["license"]),
            state=SkillQuarantineState(data["state"]),
            security_assessment_ref=str(data["security_assessment_ref"]),
            policy_version=str(data["policy_version"]),
            requested_permissions=tuple(PermissionLevel(p) for p in data.get("requested_permissions", [])),
            approved_permissions=tuple(PermissionLevel(p) for p in data.get("approved_permissions", [])),
            allowed_tools=tuple(str(t) for t in data.get("allowed_tools", [])),
            dependencies=tuple(
                SkillDependencySpec(d["skill_id"], d["version_req"]) for d in data.get("dependencies", [])
            ),
            approval_record=(
                UserApprovalRecord.from_dict(data["approval_record"]) if data.get("approval_record") else None
            ),
            created_at=str(data["created_at"]),
            updated_at=str(data["updated_at"]),
            approved_at=data.get("approved_at"),
            revoked_at=data.get("revoked_at"),
            revocation_reason=data.get("revocation_reason"),
            audit_ref=str(data["audit_ref"]),
            package_dir=data.get("package_dir"),
            transition_history=tuple(data.get("transition_history", [])),
            execution_authority_granted=False,
        )


@dataclass(frozen=True)
class AvailabilityResult:
    """Skill kullanılabilirlik sorgu sonucu (gerçek yürütme yetkisi değildir)."""

    available: bool
    skill_id: str
    version: str | None
    reasons: tuple[str, ...]
    execution_authority_granted: bool = False


class SkillRegistry:
    """Atomik kalıcılıklı, SemVer sürümlü ve fail-closed Skill Registry."""

    def __init__(
        self,
        storage_path: Path,
        *,
        authorized_approvers: frozenset[str] = frozenset({"human-owner"}),
        audit_logger: AuditLogger | None = None,
        package_validator: Any = None,
        approval_authority: Any = None,
        head_path: Path | None = None,
        registry_id: str | None = None,
        lock_path: Path | None = None,
        require_reapproval_on_load: bool = False,
    ) -> None:
        self._storage_path = storage_path.resolve()
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        self._head_path = head_path.resolve() if head_path is not None else None
        self._require_reapproval_on_load = bool(require_reapproval_on_load)
        self._registry_id = registry_id or f"reg-{hashlib.sha256(str(self._storage_path).encode('utf-8')).hexdigest()[:12]}"
        self._file_lock = InterProcessFileLock(
            lock_path.resolve() if lock_path is not None else self._storage_path.with_suffix(self._storage_path.suffix + ".lock")
        )
        self._authorized_approvers = frozenset(a.strip() for a in authorized_approvers if a.strip())
        self._audit = audit_logger
        self._validator = package_validator
        self._approval_authority = approval_authority
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, str], SkillRegistryEntry] = {}
        self._active_versions: dict[str, str] = {}
        self._revision: int = 0
        self._load_or_recover()

    @property
    def revision(self) -> int:
        return self._revision

    @property
    def registry_id(self) -> str:
        return self._registry_id

    @contextmanager
    def acquire_writer_lock(self, *, timeout_seconds: float = 2.0) -> Iterator[None]:
        self._file_lock.acquire(timeout_seconds=timeout_seconds)
        try:
            yield
        finally:
            self._file_lock.release()

    def assert_expected_revision(self, expected_revision: int) -> None:
        with self._lock:
            if self._revision != expected_revision:
                raise SkillRegistryError(
                    f"expected_revision uyuşmazlığı: beklenen={expected_revision}, mevcut={self._revision}"
                )

    def _log(self, event: str, details: dict[str, Any]) -> str:
        ref = f"reg-audit-{uuid.uuid4().hex[:10]}"
        if self._audit is not None:
            self._audit.log(event, details=dict(redact_object({"audit_ref": ref, **details})))
        return ref

    def _load_or_recover(self) -> None:
        with self._lock:
            # Yarım kalmış .tmp dosyalarını temizle
            tmp_path = self._storage_path.with_suffix(self._storage_path.suffix + ".tmp")
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
                self._log("skill_registry_tmp_recovered", {"removed_tmp": tmp_path.name})
            if not self._storage_path.is_file():
                if self._head_path is not None and self._head_path.is_file() and self._approval_authority is not None:
                    raise SkillRegistryError("Registry dosyası eksik ancak güvenilir head kaydı mevcut (fail-closed)!")
                return
            try:
                raw = json.loads(self._storage_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise SkillRegistryError(f"SkillRegistry JSON bozuk (fail-closed, boş kayıt oluşturulmadı): {exc}") from exc

            if self._approval_authority is not None:
                reg_mac = raw.get("registry_mac")
                if not reg_mac or not isinstance(reg_mac, str):
                    raise SkillRegistryError("SkillRegistry HMAC mührü (registry_mac) eksik (fail-closed)!")
                body_for_mac = {
                    "schema_version": raw.get("schema_version"),
                    "registry_id": raw.get("registry_id"),
                    "revision": raw.get("revision", 0),
                    "key_id": raw.get("key_id"),
                    "policy_version": raw.get("policy_version"),
                    "entries": raw.get("entries", []),
                    "active_versions": raw.get("active_versions", {}),
                }
                if not self._approval_authority.verify_domain_mac(DOMAIN_REGISTRY_RECORD, body_for_mac, reg_mac):
                    raise SkillRegistryError("SkillRegistry HMAC (registry_mac) doğrulaması başarısız (fail-closed)!")
                if raw.get("registry_id"):
                    self._registry_id = str(raw["registry_id"])

                # Ayrı güvenilir revizyon referansı (rollback koruması — Registry mevcutken Head ZORUNLU)
                if self._head_path is not None:
                    if not self._head_path.is_file():
                        raise SkillRegistryError(
                            "Registry mevcut ancak zorunlu registry_head.json bulunamadı (fail-closed)!"
                        )
                    try:
                        head = json.loads(self._head_path.read_text(encoding="utf-8"))
                    except Exception as exc:
                        raise SkillRegistryError(f"registry_head.json bozuk (fail-closed): {exc}") from exc
                    head_mac = str(head.get("head_mac", ""))
                    head_body = {
                        "registry_id": head.get("registry_id"),
                        "revision": head.get("revision"),
                        "registry_mac": head.get("registry_mac"),
                        "key_id": head.get("key_id"),
                        "policy_version": head.get("policy_version"),
                    }
                    if not self._approval_authority.verify_domain_mac(DOMAIN_REGISTRY_HEAD, head_body, head_mac):
                        raise SkillRegistryError("registry_head.json HMAC doğrulaması başarısız (fail-closed)!")
                    if str(head.get("registry_id")) != self._registry_id:
                        raise SkillRegistryError("registry_head.json registry_id uyuşmazlığı (fail-closed)!")
                    head_rev = int(head.get("revision", 0))
                    loaded_rev = int(raw.get("revision", 0))
                    if loaded_rev < head_rev:
                        raise SkillRegistryError(
                            f"Registry rollback tespit edildi: loaded_revision={loaded_rev} < head_revision={head_rev}"
                        )
                    if loaded_rev > head_rev:
                        raise SkillRegistryError(
                            f"Registry/Head çökme tutarsızlığı (fail-closed): loaded_revision={loaded_rev} > head_revision={head_rev}"
                        )
                    if not hmac.compare_digest(str(head.get("registry_mac", "")), reg_mac):
                        raise SkillRegistryError(
                            "Aynı revision ile farklı registry_mac tespit edildi (fork/rollback engellendi)!"
                        )
            elif "payload_sha256" in raw:
                body_for_hash = {
                    "schema_version": raw.get("schema_version"),
                    "revision": raw.get("revision", 0),
                    "entries": raw.get("entries", []),
                    "active_versions": raw.get("active_versions", {}),
                }
                expected = hashlib.sha256(
                    json.dumps(body_for_hash, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                if expected != raw["payload_sha256"]:
                    raise SkillRegistryError("SkillRegistry kalıcı dosya bütünlük (payload_sha256) doğrulaması başarısız!")

            loaded_rev = int(raw.get("revision", 0))
            if loaded_rev < self._revision:
                raise SkillRegistryError(f"Eski kayıt revizyonu reddedildi: {loaded_rev} < {self._revision}")
            self._revision = loaded_rev
            self._entries.clear()
            for item in raw.get("entries", []):
                entry = SkillRegistryEntry.from_dict(item)
                if self._approval_authority is not None and entry.state == SkillQuarantineState.APPROVED:
                    if entry.approval_record is None:
                        raise SkillRegistryError(f"APPROVED kayıtta onay kaydı eksik: {entry.skill_id}@{entry.version}")
                    ok, reason = self._approval_authority.verify_user_approval_record(
                        entry.approval_record, current_policy_version=entry.policy_version
                    )
                    if not ok:
                        raise SkillRegistryError(
                            f"Kalıcı APPROVED onay mührü geçersiz ({entry.skill_id}@{entry.version}): {reason}"
                        )
                    if self._require_reapproval_on_load:
                        now = utc_now_iso()
                        hist = (
                            *entry.transition_history,
                            {"from": "APPROVED", "to": "PENDING_APPROVAL", "at": now, "reason": "restart_reapproval_required"},
                        )
                        entry = replace(
                            entry,
                            state=SkillQuarantineState.PENDING_APPROVAL,
                            approved_permissions=(),
                            approval_record=None,
                            approved_at=None,
                            updated_at=now,
                            transition_history=hist,
                        )
                self._entries[(entry.skill_id, entry.version)] = entry
            self._active_versions = (
                {} if self._require_reapproval_on_load else {str(k): str(v) for k, v in raw.get("active_versions", {}).items()}
            )

    def _persist(self, *, expected_revision: int | None = None) -> None:
        if expected_revision is not None and self._revision != expected_revision:
            raise SkillRegistryError(
                f"expected_revision uyuşmazlığı: beklenen={expected_revision}, mevcut={self._revision}"
            )
        with self.acquire_writer_lock():
            if self._storage_path.is_file():
                try:
                    disk_raw = json.loads(self._storage_path.read_text(encoding="utf-8"))
                    disk_rev = int(disk_raw.get("revision", 0))
                except Exception as exc:
                    raise SkillRegistryError(f"Single-Writer disk revizyon okuması başarısız: {exc}") from exc
                if disk_rev != self._revision:
                    raise SkillRegistryError(
                        f"Single-Writer disk revizyon uyuşmazlığı: bellek={self._revision}, disk={disk_rev}"
                    )
            self._revision += 1
            entries_list = [e.to_dict() for e in self._entries.values()]
            active_dict = dict(self._active_versions)
            if self._approval_authority is not None:
                key_id = getattr(self._approval_authority, "key_id", "unknown")
                body = {
                    "schema_version": "1.0",
                    "registry_id": self._registry_id,
                    "revision": self._revision,
                    "key_id": key_id,
                    "policy_version": SECURITY_POLICY_VERSION,
                    "entries": entries_list,
                    "active_versions": active_dict,
                }
                reg_mac = self._approval_authority.compute_domain_mac(DOMAIN_REGISTRY_RECORD, body)
                payload = {**body, "registry_mac": reg_mac}
            else:
                body = {
                    "schema_version": "1.0",
                    "revision": self._revision,
                    "entries": entries_list,
                    "active_versions": active_dict,
                }
                digest = hashlib.sha256(
                    json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                payload = {**body, "payload_sha256": digest}
                reg_mac = ""

            tmp_path = self._storage_path.with_suffix(self._storage_path.suffix + ".tmp")
            tmp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp_path, self._storage_path)

            if self._head_path is not None and self._approval_authority is not None:
                head_body = {
                    "registry_id": self._registry_id,
                    "revision": self._revision,
                    "registry_mac": reg_mac,
                    "key_id": getattr(self._approval_authority, "key_id", "unknown"),
                    "policy_version": SECURITY_POLICY_VERSION,
                }
                head_mac = self._approval_authority.compute_domain_mac(DOMAIN_REGISTRY_HEAD, head_body)
                head_payload = {**head_body, "head_mac": head_mac}
                self._head_path.parent.mkdir(parents=True, exist_ok=True)
                head_tmp = self._head_path.with_suffix(self._head_path.suffix + ".tmp")
                head_tmp.write_text(json.dumps(head_payload, indent=2, ensure_ascii=False), encoding="utf-8")
                os.replace(head_tmp, self._head_path)

    def _assert_transition(self, current: SkillQuarantineState, target: SkillQuarantineState) -> None:
        if target not in VALID_LIFECYCLE_TRANSITIONS.get(current, frozenset()):
            self._log("skill_invalid_transition", {"from": current.value, "to": target.value})
            raise InvalidLifecycleTransitionError(f"Geçersiz yaşam döngüsü geçişi: {current.value} -> {target.value}")

    def register_skill(
        self,
        manifest: SkillPackageManifest,
        assessment: SkillSecurityAssessment,
        *,
        package_dir: Path | None = None,
    ) -> SkillRegistryEntry:
        """Yeni Skill sürümünü QUARANTINED olarak kaydeder ve inceleme sonucuna göre geçiş yapar."""
        with self._lock:
            key = (manifest.skill_id, manifest.version)
            if key in self._entries:
                existing = self._entries[key]
                if existing.package_sha256.lower() != manifest.package_sha256.lower():
                    self._log("skill_version_conflict", {"skill_id": manifest.skill_id, "version": manifest.version})
                    raise SkillVersionConflictError(
                        f"Aynı kimlik ve sürüm ({manifest.skill_id}@{manifest.version}) için farklı package_sha256!"
                    )
                raise SkillVersionConflictError(
                    f"Kayıt zaten mevcut (yinelenen ekleme reddedildi): {manifest.skill_id}@{manifest.version}"
                )

            if assessment.skill_id != manifest.skill_id or assessment.version != manifest.version:
                raise SkillRegistryError("Güvenlik incelemesi bu Skill kimliği/sürümü ile eşleşmiyor.")
            if assessment.package_sha256 and assessment.package_sha256.lower() != manifest.package_sha256.lower():
                raise SkillRegistryError("Güvenlik incelemesi package_sha256 ile eşleşmiyor.")

            now = utc_now_iso()
            history = [{"from": None, "to": SkillQuarantineState.QUARANTINED.value, "at": now, "reason": "initial_registration"}]
            target_state = SkillQuarantineState.QUARANTINED
            if assessment.quarantine_state == SkillQuarantineState.PENDING_APPROVAL:
                self._assert_transition(SkillQuarantineState.QUARANTINED, SkillQuarantineState.PENDING_APPROVAL)
                target_state = SkillQuarantineState.PENDING_APPROVAL
                history.append({"from": "QUARANTINED", "to": "PENDING_APPROVAL", "at": now, "reason": "security_gate_passed"})
            elif assessment.quarantine_state == SkillQuarantineState.REJECTED:
                self._assert_transition(SkillQuarantineState.QUARANTINED, SkillQuarantineState.REJECTED)
                target_state = SkillQuarantineState.REJECTED
                history.append({"from": "QUARANTINED", "to": "REJECTED", "at": now, "reason": "security_gate_rejected"})

            audit_ref = self._log(
                "skill_registered",
                {"skill_id": manifest.skill_id, "version": manifest.version, "state": target_state.value},
            )
            entry = SkillRegistryEntry(
                entry_id=f"skreg-{uuid.uuid4().hex[:10]}",
                skill_id=manifest.skill_id,
                version=manifest.version,
                schema_version=manifest.schema_version,
                package_sha256=manifest.package_sha256,
                source=manifest.source,
                source_revision=manifest.source_revision,
                license=manifest.license,
                state=target_state,
                security_assessment_ref=assessment.audit_ref,
                policy_version=assessment.policy_version,
                requested_permissions=manifest.requested_permissions,
                approved_permissions=(),
                allowed_tools=manifest.allowed_tools,
                dependencies=manifest.dependencies,
                approval_record=None,
                created_at=now,
                updated_at=now,
                approved_at=None,
                revoked_at=None,
                revocation_reason=None,
                audit_ref=audit_ref,
                package_dir=str(package_dir.resolve()) if package_dir else None,
                transition_history=tuple(history),
                execution_authority_granted=False,
            )
            self._entries[key] = entry
            self._persist()
            return entry

    def _validate_approval(
        self,
        entry: SkillRegistryEntry,
        approval: UserApprovalRecord,
        *,
        now_epoch: float,
        current_policy_version: str,
    ) -> None:
        if self._approval_authority is not None:
            if approval.is_synthetic_test:
                raise SkillApprovalError("Sentetik test onayı güvenilir çalışma zamanında reddedildi.")
            if not approval.record_mac:
                raise SkillApprovalError("Mühürsüz eski onay kaydı güvenilir çalışma zamanında reddedildi.")
            ok, reason = self._approval_authority.verify_user_approval_record(
                approval, current_policy_version=current_policy_version, now_epoch=now_epoch
            )
            if not ok:
                raise SkillApprovalError(f"Onay kaydı mührü doğrulanamadı: {reason}")
        if approval.approver_id.strip().lower() in _FORBIDDEN_APPROVERS or approval.approver_id not in self._authorized_approvers:
            raise SkillApprovalError(f"Yetkisiz veya sahte onaylayan aktör: {approval.approver_id!r}")
        if approval.skill_id != entry.skill_id:
            raise SkillApprovalError("Onay kaydı başka bir Skill'e ait.")
        if approval.version != entry.version:
            raise SkillApprovalError("Onay kaydı başka bir sürüme ait.")
        if approval.package_sha256.lower() != entry.package_sha256.lower():
            raise SkillApprovalError("Onay kaydı başka bir package_sha256'ya ait.")
        if approval.assessment_audit_ref != entry.security_assessment_ref:
            raise SkillApprovalError("Onay kaydı mevcut güvenlik inceleme referansı ile eşleşmiyor.")
        if approval.policy_version != current_policy_version or entry.policy_version != current_policy_version:
            raise SkillApprovalError("Güvenlik politikası sürümü değiştiği için onay geçersiz.")
        if approval.expires_at_epoch is not None and now_epoch >= approval.expires_at_epoch:
            raise SkillApprovalError("Kullanıcı onayının geçerlilik süresi dolmuş.")
        if not set(approval.approved_permissions).issubset(set(entry.requested_permissions)):
            raise SkillApprovalError("Onaylanan izin kapsamı güvenlik incelemesindeki kapsamdan geniş olamaz.")

    def approve_skill(
        self,
        skill_id: str,
        version: str,
        approval: UserApprovalRecord,
        *,
        now_epoch: float | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
        set_active: bool = False,
    ) -> SkillRegistryEntry:
        """PENDING_APPROVAL durumundaki Skill'i doğrulanmış kullanıcı onayıyla APPROVED yapar."""
        with self._lock:
            key = (skill_id, version)
            if key not in self._entries:
                raise SkillRegistryError(f"Skill kaydı bulunamadı: {skill_id}@{version}")
            entry = self._entries[key]
            self._assert_transition(entry.state, SkillQuarantineState.APPROVED)
            self._validate_approval(
                entry,
                approval,
                now_epoch=now_epoch if now_epoch is not None else time.time(),
                current_policy_version=current_policy_version,
            )

            now = utc_now_iso()
            hist = (*entry.transition_history, {"from": entry.state.value, "to": "APPROVED", "at": now, "by": approval.approver_id})
            audit_ref = self._log("skill_approved", {"skill_id": skill_id, "version": version, "approver": approval.approver_id})
            updated = replace(
                entry,
                state=SkillQuarantineState.APPROVED,
                approved_permissions=approval.approved_permissions,
                approval_record=approval,
                updated_at=now,
                approved_at=now,
                audit_ref=audit_ref,
                transition_history=hist,
            )
            self._entries[key] = updated
            if set_active:
                self._active_versions[skill_id] = version
            self._persist()
            return updated

    def approve_skill_with_sealed_record(
        self,
        skill_id: str,
        version: str,
        sealed: Any,
        *,
        expected_workspace_key: str | None = None,
        now_epoch: float | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
        set_active: bool = False,
    ) -> SkillRegistryEntry:
        """TrustedApprovalAuthority tarafından mühürlenmiş etkileşimli kullanıcı onayıyla APPROVED yapar."""
        if self._approval_authority is None:
            raise SkillApprovalError("TrustedApprovalAuthority yapılandırılmadan mühürlü onay doğrulanamaz.")
        ok, reason = self._approval_authority.verify_sealed_approval(
            sealed,
            expected_workspace_key=expected_workspace_key,
            current_policy_version=current_policy_version,
            now_epoch=now_epoch,
            allow_synthetic=False,
        )
        if not ok:
            raise SkillApprovalError(f"Mühürlü kullanıcı onayı doğrulaması başarısız: {reason}")
        rec = UserApprovalRecord(
            approval_id=sealed.approval_id,
            approver_id=sealed.approver_id,
            skill_id=sealed.skill_id,
            version=sealed.version,
            package_sha256=sealed.package_sha256,
            assessment_audit_ref=sealed.assessment_audit_ref,
            policy_version=sealed.policy_version,
            approved_permissions=sealed.approved_permissions,
            approved_tools=sealed.approved_tools,
            approved_at=sealed.approved_at,
            expires_at_epoch=sealed.expires_at_epoch,
            is_synthetic_test=False,
            record_mac=sealed.record_mac,
            key_id=getattr(sealed, "key_id", None),
            request_id=sealed.request_id,
            session_id=sealed.session_id,
            origin=sealed.origin,
            workspace_key=sealed.workspace_key,
            project_id=sealed.project_id,
        )
        return self.approve_skill(
            skill_id,
            version,
            rec,
            now_epoch=now_epoch,
            current_policy_version=current_policy_version,
            set_active=set_active,
        )

    def set_active_version(self, skill_id: str, version: str) -> None:
        with self._lock:
            avail = self.check_availability(skill_id, version)
            if not avail.available:
                raise SkillRegistryError(f"Aktif sürüm yapılamaz ({skill_id}@{version}): {', '.join(avail.reasons)}")
            self._active_versions[skill_id] = version
            self._log("skill_active_version_changed", {"skill_id": skill_id, "version": version})
            self._persist()

    def deprecate_skill(self, skill_id: str, version: str, *, actor_id: str, reason: str) -> SkillRegistryEntry:
        with self._lock:
            if actor_id not in self._authorized_approvers:
                raise SkillApprovalError(f"Yetkisiz aktör: {actor_id!r}")
            key = (skill_id, version)
            entry = self._entries[key]
            self._assert_transition(entry.state, SkillQuarantineState.DEPRECATED)
            now = utc_now_iso()
            hist = (*entry.transition_history, {"from": entry.state.value, "to": "DEPRECATED", "at": now, "reason": redact_text(reason)})
            audit_ref = self._log("skill_deprecated", {"skill_id": skill_id, "version": version, "reason": reason})
            updated = replace(entry, state=SkillQuarantineState.DEPRECATED, updated_at=now, audit_ref=audit_ref, transition_history=hist)
            self._entries[key] = updated
            if self._active_versions.get(skill_id) == version:
                del self._active_versions[skill_id]
            self._persist()
            return updated

    def revoke_skill(self, skill_id: str, version: str, *, actor_id: str, reason: str) -> SkillRegistryEntry:
        with self._lock:
            if actor_id not in self._authorized_approvers:
                raise SkillApprovalError(f"Yetkisiz aktör: {actor_id!r}")
            key = (skill_id, version)
            entry = self._entries[key]
            self._assert_transition(entry.state, SkillQuarantineState.REVOKED)
            now = utc_now_iso()
            hist = (*entry.transition_history, {"from": entry.state.value, "to": "REVOKED", "at": now, "reason": redact_text(reason)})
            audit_ref = self._log("skill_revoked", {"skill_id": skill_id, "version": version, "reason": reason})
            updated = replace(
                entry,
                state=SkillQuarantineState.REVOKED,
                updated_at=now,
                revoked_at=now,
                revocation_reason=redact_text(reason),
                audit_ref=audit_ref,
                transition_history=hist,
            )
            self._entries[key] = updated
            if self._active_versions.get(skill_id) == version:
                del self._active_versions[skill_id]
            self._persist()
            return updated

    def rollback_to_version(
        self,
        skill_id: str,
        target_version: str,
        approval: UserApprovalRecord,
        *,
        now_epoch: float | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
    ) -> SkillRegistryEntry:
        """Yalnızca REVOKED/REJECTED olmayan eski güvenli sürüme kontrollü geri dönüş."""
        with self._lock:
            key = (skill_id, target_version)
            if key not in self._entries:
                raise SkillRegistryError(f"Hedef sürüm bulunamadı: {skill_id}@{target_version}")
            entry = self._entries[key]
            if entry.state in (SkillQuarantineState.REVOKED, SkillQuarantineState.REJECTED):
                raise InvalidLifecycleTransitionError(f"{entry.state.value} durumundaki sürüme geri dönülemez.")
            if entry.state == SkillQuarantineState.DEPRECATED:
                entry = self.approve_skill(
                    skill_id,
                    target_version,
                    approval,
                    now_epoch=now_epoch,
                    current_policy_version=current_policy_version,
                    set_active=True,
                )
            else:
                self._validate_approval(
                    entry,
                    approval,
                    now_epoch=now_epoch if now_epoch is not None else time.time(),
                    current_policy_version=current_policy_version,
                )
                self.set_active_version(skill_id, target_version)
            self._log("skill_rollback_completed", {"skill_id": skill_id, "target_version": target_version})
            return entry

    def resolve_dependencies(
        self,
        skill_id: str,
        version: str,
        *,
        now_epoch: float | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
    ) -> tuple[bool, list[str]]:
        """Registry seviyesinde bağımlılıkların APPROVED, döngüsüz ve uyumlu olduğunu doğrular."""
        errors: list[str] = []
        visiting: set[tuple[str, str]] = set()
        visited: set[tuple[str, str]] = set()
        now_ts = now_epoch if now_epoch is not None else time.time()

        def dfs(sid: str, ver: str) -> None:
            node_key = (sid, ver)
            if node_key in visiting:
                errors.append(f"circular_dependency:{sid}@{ver}")
                return
            if node_key in visited:
                return
            entry = self._entries.get(node_key)
            if entry is None:
                errors.append(f"missing_entry:{sid}@{ver}")
                return
            visiting.add(node_key)
            parent_perms = set(entry.approved_permissions or entry.requested_permissions)
            for dep in entry.dependencies:
                candidates = [
                    e for (k_sid, _), e in self._entries.items()
                    if k_sid == dep.skill_id and satisfies_version_req(e.version, dep.version_req)
                ]
                if not candidates:
                    errors.append(f"missing_or_incompatible_dependency:{dep.skill_id}({dep.version_req})")
                    continue
                approved_cands = [
                    e for e in candidates
                    if e.state == SkillQuarantineState.APPROVED
                    and e.policy_version == current_policy_version
                    and (e.approval_record is not None)
                    and (e.approval_record.expires_at_epoch is None or now_ts < e.approval_record.expires_at_epoch)
                ]
                if not approved_cands:
                    errors.append(f"unapproved_or_revoked_dependency:{dep.skill_id}")
                    continue
                approved_cands.sort(
                    key=lambda e: (
                        parse_semver(e.version).major,
                        parse_semver(e.version).minor,
                        parse_semver(e.version).patch,
                        1 if not parse_semver(e.version).prerelease else 0,
                        parse_semver(e.version).prerelease,
                    ),
                    reverse=True,
                )
                chosen = approved_cands[0]
                if not set(chosen.approved_permissions).issubset(parent_perms):
                    errors.append(f"dependency_permission_escalation:{dep.skill_id}")
                dfs(chosen.skill_id, chosen.version)
            visiting.remove(node_key)
            visited.add(node_key)

        dfs(skill_id, version)
        return (not errors), errors

    def check_availability(
        self,
        skill_id: str,
        version: str | None = None,
        *,
        now_epoch: float | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
        verify_disk_integrity: bool = False,
    ) -> AvailabilityResult:
        with self._lock:
            ver = version or self._active_versions.get(skill_id)
            if ver is None or (skill_id, ver) not in self._entries:
                return AvailabilityResult(False, skill_id, ver, ("entry_not_found",))
            entry = self._entries[(skill_id, ver)]
            reasons: list[str] = []
            now_ts = now_epoch if now_epoch is not None else time.time()

            if entry.state != SkillQuarantineState.APPROVED:
                reasons.append(f"state_not_approved:{entry.state.value}")
            if entry.approval_record is None:
                reasons.append("missing_user_approval")
            else:
                if entry.approval_record.expires_at_epoch is not None and now_ts >= entry.approval_record.expires_at_epoch:
                    reasons.append("approval_expired")
                if entry.approval_record.package_sha256.lower() != entry.package_sha256.lower():
                    reasons.append("approval_hash_mismatch")
                if self._approval_authority is not None:
                    ok, reason = self._approval_authority.verify_user_approval_record(
                        entry.approval_record, current_policy_version=current_policy_version, now_epoch=now_ts
                    )
                    if not ok:
                        reasons.append(f"approval_seal_invalid:{reason}")
            if entry.policy_version != current_policy_version:
                reasons.append("policy_version_mismatch")

            dep_ok, dep_errs = self.resolve_dependencies(
                skill_id, ver, now_epoch=now_ts, current_policy_version=current_policy_version
            )
            if not dep_ok:
                reasons.extend(dep_errs)

            if verify_disk_integrity and entry.package_dir and self._validator is not None:
                pkg_res, _ = self._validator.validate_directory(Path(entry.package_dir))
                if not (pkg_res.structural_valid and pkg_res.files_valid and pkg_res.package_hash_valid):
                    reasons.append("disk_integrity_failed")

            return AvailabilityResult(not reasons, skill_id, ver, tuple(reasons), execution_authority_granted=False)

    # --- Metadata-only Sorgu Arayüzleri (SKILL.md gövdesi yüklenmez) ---

    def get_by_id_version(self, skill_id: str, version: str) -> SkillRegistryEntry | None:
        return self._entries.get((skill_id, version))

    def get_active(self, skill_id: str) -> SkillRegistryEntry | None:
        ver = self._active_versions.get(skill_id)
        return self._entries.get((skill_id, ver)) if ver else None

    def list_approved(self) -> list[SkillRegistryEntry]:
        return [e for e in self._entries.values() if e.state == SkillQuarantineState.APPROVED]

    def list_by_status(self, state: SkillQuarantineState) -> list[SkillRegistryEntry]:
        return [e for e in self._entries.values() if e.state == state]

    def list_by_source(self, source: str) -> list[SkillRegistryEntry]:
        return [e for e in self._entries.values() if e.source == source]

    def version_history(self, skill_id: str) -> list[SkillRegistryEntry]:
        items = [e for (sid, _), e in self._entries.items() if sid == skill_id]
        items.sort(
            key=lambda e: (
                parse_semver(e.version).major,
                parse_semver(e.version).minor,
                parse_semver(e.version).patch,
                1 if not parse_semver(e.version).prerelease else 0,
                parse_semver(e.version).prerelease,
            ),
            reverse=True,
        )
        return items

    def restore_from_backup(self, backup_path: Path, *, actor_id: str) -> int:
        """Kontrollü yedekten geri yükleme: tüm eski APPROVED onaylarını geçersizleştirir."""
        with self._lock:
            if actor_id not in self._authorized_approvers:
                raise SkillApprovalError(f"Yetkisiz aktör: {actor_id!r}")
            raw = json.loads(backup_path.read_text(encoding="utf-8"))
            now = utc_now_iso()
            invalidated = 0
            new_entries: dict[tuple[str, str], SkillRegistryEntry] = {}
            for item in raw.get("entries", []):
                entry = SkillRegistryEntry.from_dict(item)
                if entry.state == SkillQuarantineState.APPROVED:
                    hist = (
                        *entry.transition_history,
                        {"from": "APPROVED", "to": "PENDING_APPROVAL", "at": now, "reason": "backup_restore_reapproval_required"},
                    )
                    entry = replace(
                        entry,
                        state=SkillQuarantineState.PENDING_APPROVAL,
                        approved_permissions=(),
                        approval_record=None,
                        approved_at=None,
                        updated_at=now,
                        transition_history=hist,
                    )
                    invalidated += 1
                new_entries[(entry.skill_id, entry.version)] = entry
            self._entries = new_entries
            self._active_versions.clear()
            self._log("skill_registry_restored_from_backup", {"actor_id": actor_id, "invalidated_approvals": invalidated})
            self._persist()
            return invalidated

    def revocation_history(self) -> list[SkillRegistryEntry]:
        return [e for e in self._entries.values() if e.state == SkillQuarantineState.REVOKED]
