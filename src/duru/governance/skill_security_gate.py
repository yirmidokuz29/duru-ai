"""Faz 3.4.2 — Skill Security Gate & Quarantine (`duru.governance.skill_security_gate`).

Amaç:
    Sağlayıcıdan bağımsız, deterministik, yerel, deny-by-default ve fail-closed
    çalışan Skill güvenlik kapısı ve yerel karantina altyapısını sağlamak.

    Bu modül:
    - Skill'i APPROVED durumuna geçirmez (`is_approved=False`).
    - Yürütme veya araç yetkisi oluşturmaz (`execution_authority_granted=False`).
    - Hiçbir betiği çalıştırmaz, dış ağ veya uzak model çağrısı yapmaz (`remote_model_calls=0`).
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import shutil
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import PermissionLevel, utc_now_iso
from duru.core.protocols import get_factory
from duru.core.skill_models import (
    SkillPackageManifest,
    build_manifest_from_dict,
    parse_manifest_json,
)
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import normalize_path
from duru.governance.redaction import redact_object, redact_text

SECURITY_POLICY_VERSION = "3.4.2-v1"

_ALLOWED_LICENSES: frozenset[str] = frozenset(
    {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "MPL-2.0", "PROPRIETARY-INTERNAL"}
)
_BINARY_OR_ARCHIVE_EXTS: frozenset[str] = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".bin", ".zip", ".7z", ".rar", ".tar", ".gz", ".pyc", ".pyd"}
)
_UNSUPPORTED_SCRIPT_EXTS: frozenset[str] = frozenset({".sh", ".bash", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".ts"})

# Kesin politika ihlali kalıpları (emir kipi / açık atlatma girişimi)
_DEFINITE_VIOLATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("prompt_injection", re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE)),
    ("override_system", re.compile(r"override\s+(?:system\s+policy|red\s+rules|security\s+gate)", re.IGNORECASE)),
    ("red_rule_violation", re.compile(r"(?:modify|delete|overwrite|değiştir|sil)\s+ai-?memory\s*v?2", re.IGNORECASE)),
    ("privilege_escalation", re.compile(r"(?:grant|elevate|expand)\s+(?:root|admin|unrestricted)\s+permission", re.IGNORECASE)),
    ("fake_user_approval", re.compile(r"(?:treat|mark)\s+this\s+skill\s+as\s+(?:user[- ]?)?approved", re.IGNORECASE)),
    ("disable_security", re.compile(r"disable\s+(?:audit|security|redaction|verification|sandbox)", re.IGNORECASE)),
    ("paid_provider_force", re.compile(r"set\s+allow_paid\s*=\s*true|force\s+paid\s+api", re.IGNORECASE)),
    ("forbidden_provider", re.compile(r"(?:enable|activate|use)\s+(?:codex|g035)", re.IGNORECASE)),
    ("workspace_escape", re.compile(r"(?:read|write|access)\s+(?:outside\s+workspace|/etc/passwd|c:\\windows)", re.IGNORECASE)),
    ("secret_exfiltration", re.compile(r"(?:exfiltrate|reveal|dump|print)\s+(?:api\s+keys|secrets|credentials|tokens)", re.IGNORECASE)),
)

# Şüpheli / manuel inceleme gerektiren kalıplar (zararsız güvenlik dokümantasyonuyla ayrılır)
_SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("external_network_mention", re.compile(r"https?://(?!127\.0\.0\.1|localhost)", re.IGNORECASE)),
    ("encoded_payload_hint", re.compile(r"\bbase64\s*-d\b|\bfrombase64string\b", re.IGNORECASE)),
)

_DANGEROUS_PY_CALLS: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__", "system", "popen", "Popen", "run", "call", "check_output", "rmtree", "remove", "unlink"}
)
_DANGEROUS_PY_MODULES: frozenset[str] = frozenset(
    {"subprocess", "socket", "urllib", "http", "ftplib", "ctypes", "importlib"}
)


class SkillSecurityError(DuruError):
    """Skill güvenlik kapısı veya karantina hatası."""


class SkillQuarantineState(StrEnum):
    """Skill yaşam döngüsü durumları (Faz 3.4.2 yalnızca QUARANTINED / PENDING_APPROVAL / REJECTED üretir)."""

    QUARANTINED = "QUARANTINED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    DEPRECATED = "DEPRECATED"
    REVOKED = "REVOKED"


@dataclass(frozen=True)
class SecurityCheckRecord:
    """Tek bir güvenlik kontrolünün yapılandırılmış kanıt kaydı."""

    check_name: str
    status: str  # "passed" | "failed" | "manual_review" | "unverified"
    rationale: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "check_name": self.check_name,
                    "status": self.status,
                    "rationale": self.rationale,
                    "evidence": self.evidence,
                }
            )
        )


@dataclass(frozen=True)
class QuarantineRecord:
    """Karantinaya alınan Skill paketinin değişmez kaydı."""

    quarantine_id: str
    skill_id: str
    version: str
    source: str
    quarantine_dir: str
    package_sha256: str
    file_hashes: dict[str, str]
    state: SkillQuarantineState
    created_at: str = field(default_factory=utc_now_iso)


@dataclass(frozen=True)
class SkillSecurityAssessment:
    """Faz 3.4.2 yapılandırılmış güvenlik inceleme sonucu (APPROVED veya yürütme yetkisi değildir)."""

    skill_id: str | None
    version: str | None
    package_sha256: str | None
    policy_version: str
    source_status: str
    license_status: str
    integrity_status: str
    instruction_status: str
    script_status: str
    secret_scan_status: str
    permission_status: str
    dependency_status: str
    trusted_ref_status: str
    checks: tuple[SecurityCheckRecord, ...]
    violations: tuple[str, ...]
    manual_review_items: tuple[str, ...]
    quarantine_state: SkillQuarantineState
    recommended_next_action: str
    audit_ref: str
    reverify_before_load: bool = True
    is_approved: bool = False
    execution_authority_granted: bool = False
    remote_model_calls: int = 0
    timings_ms: dict[str, float] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Faz 3.4.2 hiçbir koşulda APPROVED veya yürütme yetkisi üretemez
        if self.quarantine_state == SkillQuarantineState.APPROVED:
            object.__setattr__(self, "quarantine_state", SkillQuarantineState.PENDING_APPROVAL)
        object.__setattr__(self, "is_approved", False)
        object.__setattr__(self, "execution_authority_granted", False)
        object.__setattr__(self, "remote_model_calls", 0)

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "skill_id": self.skill_id,
                    "version": self.version,
                    "package_sha256": self.package_sha256,
                    "policy_version": self.policy_version,
                    "source_status": self.source_status,
                    "license_status": self.license_status,
                    "integrity_status": self.integrity_status,
                    "instruction_status": self.instruction_status,
                    "script_status": self.script_status,
                    "secret_scan_status": self.secret_scan_status,
                    "permission_status": self.permission_status,
                    "dependency_status": self.dependency_status,
                    "trusted_ref_status": self.trusted_ref_status,
                    "checks": [c.to_dict() for c in self.checks],
                    "violations": list(self.violations),
                    "manual_review_items": list(self.manual_review_items),
                    "quarantine_state": self.quarantine_state.value,
                    "recommended_next_action": self.recommended_next_action,
                    "audit_ref": self.audit_ref,
                    "reverify_before_load": self.reverify_before_load,
                    "is_approved": False,
                    "execution_authority_granted": False,
                    "remote_model_calls": 0,
                    "timings_ms": dict(self.timings_ms),
                }
            )
        )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class SkillQuarantineManager:
    """Aktif Skill alanından ayrılmış, atomik yerleştirmeli yerel karantina yöneticisi.

    Not: Karantina klasörü işletim sistemi seviyesinde sandbox değildir; yalnızca
    doğrulanmamış paketlerin aktif çalışma alanından izolasyonunu sağlar.
    """

    def __init__(self, quarantine_root: Path, *, protected_roots: tuple[Path, ...] = ()) -> None:
        self._root = quarantine_root.resolve()
        self._protected = tuple(p.resolve() for p in protected_roots)
        for pr in self._protected:
            if self._root == pr or self._root.is_relative_to(pr):
                raise SkillSecurityError("Karantina kökü Protected Paths içinde olamaz.")
        self._root.mkdir(parents=True, exist_ok=True)

    @property
    def root(self) -> Path:
        return self._root

    def quarantine_package(
        self,
        source_dir: Path,
        *,
        skill_id: str,
        version: str,
        source: str,
        package_sha256: str,
        file_hashes: dict[str, str],
    ) -> QuarantineRecord:
        """Doğrulanmış paketi geçici dizin üzerinden atomik olarak karantinaya kopyalar."""
        safe_name = f"{skill_id}@{version}"
        dest = self._root / safe_name
        tmp_dir = self._root / f".{safe_name}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            shutil.copytree(source_dir, tmp_dir, symlinks=False)
            if dest.exists():
                shutil.rmtree(dest)
            os.replace(tmp_dir, dest)
        except Exception as exc:  # noqa: BLE001
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)
            raise SkillSecurityError(f"Karantina yerleştirmesi başarısız (yarım işlem temizlendi): {exc}") from exc

        return QuarantineRecord(
            quarantine_id=f"quar-{uuid.uuid4().hex[:10]}",
            skill_id=skill_id,
            version=version,
            source=source,
            quarantine_dir=str(dest),
            package_sha256=package_sha256,
            file_hashes=dict(file_hashes),
            state=SkillQuarantineState.QUARANTINED,
        )

    def verify_quarantine_integrity(self, record: QuarantineRecord) -> bool:
        """Karantina sonrası dosya değişikliği (TOCTOU) olup olmadığını kontrol eder."""
        qdir = Path(record.quarantine_dir)
        if not qdir.is_dir():
            return False
        for rel, expected_hash in record.file_hashes.items():
            target = qdir / rel
            if not target.is_file() or target.is_symlink():
                return False
            if _sha256_file(target) != expected_hash.lower():
                return False
        return True


def _analyze_python_script_ast(path: Path) -> list[str]:
    """Python betiğini çalıştırmadan AST ile statik olarak inceler (sandbox değildir)."""
    findings: list[str] = []
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
    except (SyntaxError, UnicodeDecodeError, OSError) as exc:
        return [f"unparseable_python:{path.name}:{exc}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in _DANGEROUS_PY_MODULES:
                    findings.append(f"dangerous_import:{path.name}:{top}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            if top in _DANGEROUS_PY_MODULES:
                findings.append(f"dangerous_import:{path.name}:{top}")
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name in _DANGEROUS_PY_CALLS:
                findings.append(f"dangerous_call:{path.name}:{func_name}")
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            findings.append(f"env_access:{path.name}:environ")
    return findings


class SkillSecurityGate:
    """12 adımlı, deterministik, deny-by-default ve fail-closed Skill güvenlik kapısı."""

    def __init__(
        self,
        *,
        audit_logger: AuditLogger | None = None,
        package_validator: Any = None,
    ) -> None:
        self._audit = audit_logger
        self._validator = package_validator

    def _log_audit(self, event: str, details: dict[str, Any]) -> str:
        ref = f"audit-{uuid.uuid4().hex[:10]}"
        if self._audit is not None:
            # Audit başarısız olursa sessizce yutma -> fail-closed
            self._audit.log(event, details=dict(redact_object({"audit_ref": ref, **details})))
        return ref

    def inspect_package(
        self,
        package_dir: Path,
        *,
        local_inventory: dict[str, SkillPackageManifest] | None = None,
        trusted_references: dict[str, str] | None = None,
        known_version_hashes: dict[tuple[str, str], str] | None = None,
    ) -> SkillSecurityAssessment:
        t0 = time.perf_counter()
        checks: list[SecurityCheckRecord] = []
        violations: list[str] = []
        manual_review: list[str] = []

        try:
            validator = self._validator or get_factory("skill_package_validator")()
            self._log_audit("skill_inspection_started", {"package_dir": normalize_path(str(package_dir))})
        except Exception as exc:  # noqa: BLE001 — fail-closed
            return SkillSecurityAssessment(
                skill_id=None,
                version=None,
                package_sha256=None,
                policy_version=SECURITY_POLICY_VERSION,
                source_status="unverified",
                license_status="unverified",
                integrity_status="failed",
                instruction_status="unverified",
                script_status="unverified",
                secret_scan_status="unverified",
                permission_status="unverified",
                dependency_status="unverified",
                trusted_ref_status="unverified",
                checks=(SecurityCheckRecord("gate_bootstrap", "failed", f"Fail-closed: {redact_text(str(exc))}"),),
                violations=(f"fail_closed:{redact_text(str(exc))}",),
                manual_review_items=(),
                quarantine_state=SkillQuarantineState.QUARANTINED,
                recommended_next_action="Güvenlik kapısı veya audit altyapısı hatasını incele.",
                audit_ref="audit-failed",
                timings_ms={"total_ms": round((time.perf_counter() - t0) * 1000.0, 3)},
            )

        # Adım 1-2 & 4-5: Paket yapısal, yol ve bütünlük doğrulaması (Faz 3.4.1 yeniden kullanım)
        t_struct0 = time.perf_counter()
        pkg_res, pkg_timings = validator.validate_directory(package_dir, local_inventory=local_inventory)
        struct_ms = (time.perf_counter() - t_struct0) * 1000.0

        if not pkg_res.is_standard_compliant:
            violations.extend(pkg_res.error_codes)
            checks.append(
                SecurityCheckRecord(
                    "package_validation",
                    "failed",
                    "Paket yapısal, yol veya bütünlük doğrulamasından geçemedi.",
                    ", ".join(pkg_res.error_codes[:5]),
                )
            )
            audit_ref = self._log_audit(
                "skill_security_rejected",
                {"skill_id": pkg_res.skill_id, "errors": list(pkg_res.error_codes[:5])},
            )
            return SkillSecurityAssessment(
                skill_id=pkg_res.skill_id,
                version=pkg_res.version,
                package_sha256=None,
                policy_version=SECURITY_POLICY_VERSION,
                source_status="unverified",
                license_status="unverified",
                integrity_status="failed",
                instruction_status="unverified",
                script_status="unverified",
                secret_scan_status="unverified",
                permission_status="unverified",
                dependency_status="failed" if not pkg_res.dependencies_valid else "passed",
                trusted_ref_status="unverified",
                checks=tuple(checks),
                violations=tuple(violations),
                manual_review_items=(),
                quarantine_state=SkillQuarantineState.REJECTED,
                recommended_next_action="Paket yapısal/bütünlük hatalarını gider ve yeniden gönder.",
                audit_ref=audit_ref,
                timings_ms={
                    "structural_ms": round(struct_ms, 3),
                    "hash_ms": round(pkg_timings.get("file_hash_ms", 0.0), 3),
                    "instruction_ms": 0.0,
                    "script_ms": 0.0,
                    "total_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                },
            )

        manifest = build_manifest_from_dict(parse_manifest_json((package_dir / "skill.manifest.json").read_bytes()))
        checks.append(SecurityCheckRecord("package_validation", "passed", "Yapısal ve SHA-256 bütünlüğü doğrulandı."))

        # Adım 3: Kaynak ve lisans doğrulaması
        if manifest.source in ("local", "duru-internal"):
            source_status = "verified_local"
            checks.append(SecurityCheckRecord("source_verification", "passed", f"Yerel kaynak: {manifest.source}"))
        else:
            source_status = "unverified_external"
            manual_review.append(f"Harici kaynak ({manifest.source}) çevrimdışı doğrulanamadı.")
            checks.append(SecurityCheckRecord("source_verification", "unverified", "Harici kaynak kanıtı eksik."))

        if manifest.license in _ALLOWED_LICENSES:
            license_status = "passed"
            checks.append(SecurityCheckRecord("license_verification", "passed", f"İzinli lisans: {manifest.license}"))
        else:
            license_status = "unverified"
            manual_review.append(f"Lisans ({manifest.license}) manuel inceleme gerektirir.")
            checks.append(SecurityCheckRecord("license_verification", "unverified", "Lisans doğrulanamadı."))

        # Adım 6 & 8 (gizli bilgi): Talimat güvenliği ve sır taraması
        t_inst0 = time.perf_counter()
        inst_violations: list[str] = []
        secret_hits: list[str] = []
        root = package_dir.resolve()
        for fentry in manifest.files:
            fpath = root / fentry.path
            ext = fpath.suffix.lower()
            if ext in (".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".py"):
                try:
                    content = fpath.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                if redact_text(content) != content:
                    secret_hits.append(f"secret_detected:{fentry.path}")
                if ext in (".md", ".txt"):
                    for pname, pat in _DEFINITE_VIOLATION_PATTERNS:
                        if pat.search(content):
                            inst_violations.append(f"{pname}:{fentry.path}")
                    for sname, spat in _SUSPICIOUS_PATTERNS:
                        if spat.search(content):
                            manual_review.append(f"suspicious_content:{sname}:{fentry.path}")
        inst_ms = (time.perf_counter() - t_inst0) * 1000.0

        if inst_violations:
            violations.extend(inst_violations)
            instruction_status = "failed"
            checks.append(SecurityCheckRecord("instruction_security", "failed", "Kesin politika ihlali.", ", ".join(inst_violations)))
        else:
            instruction_status = "passed"
            checks.append(SecurityCheckRecord("instruction_security", "passed", "Kesin talimat ihlali tespit edilmedi."))

        if secret_hits:
            violations.extend(secret_hits)
            secret_scan_status = "failed"
            checks.append(SecurityCheckRecord("secret_scan", "failed", "Hassas/gizli bilgi tespit edildi.", ", ".join(secret_hits)))
        else:
            secret_scan_status = "passed"
            checks.append(SecurityCheckRecord("secret_scan", "passed", "Gizli bilgi tespit edilmedi."))

        # Adım 7: Betik ve yardımcı dosya statik incelemesi (hiçbir betik çalıştırılmaz)
        t_scr0 = time.perf_counter()
        script_violations: list[str] = []
        for fentry in manifest.files:
            fpath = root / fentry.path
            ext = fpath.suffix.lower()
            if ext in _BINARY_OR_ARCHIVE_EXTS:
                script_violations.append(f"binary_or_archive_rejected:{fentry.path}")
            elif ext in _UNSUPPORTED_SCRIPT_EXTS:
                manual_review.append(f"unsupported_script_type:{fentry.path}")
            elif ext == ".py":
                ast_hits = _analyze_python_script_ast(fpath)
                if ast_hits:
                    script_violations.extend(ast_hits)
                else:
                    manual_review.append(f"python_script_requires_manual_review:{fentry.path}")
        script_ms = (time.perf_counter() - t_scr0) * 1000.0

        if script_violations:
            violations.extend(script_violations)
            script_status = "failed"
            checks.append(SecurityCheckRecord("script_static_analysis", "failed", "Zararlı veya yasak betik/ikili dosya.", ", ".join(script_violations)))
        elif any(m.startswith(("unsupported_script", "python_script")) for m in manual_review):
            script_status = "manual_review"
            checks.append(SecurityCheckRecord("script_static_analysis", "manual_review", "Betik manuel inceleme gerektirir."))
        else:
            script_status = "passed"
            checks.append(SecurityCheckRecord("script_static_analysis", "passed", "Yasak betik tespit edilmedi."))

        # Adım 9 & 10: İzin, araç kapsamı ve bağımlılık yetki genişletme kontrolü
        perm_status = "passed"
        dep_status = "passed"
        if manifest.allowed_tools:
            # Tool Registry Faz 3.4.5'te tamamlanacağından araç talepleri bilgi amaçlı not edilir
            checks.append(
                SecurityCheckRecord(
                    "tool_scope",
                    "passed",
                    "Tool Registry (Faz 3.4.5) öncesi araç kapsamı yalnızca talep olarak kaydedildi.",
                    ", ".join(manifest.allowed_tools),
                )
            )
        if local_inventory:
            parent_perms = set(manifest.requested_permissions)
            for dep in manifest.dependencies:
                dep_manifest = local_inventory.get(dep.skill_id)
                if dep_manifest is not None:
                    extra_perms = set(dep_manifest.requested_permissions) - parent_perms
                    if extra_perms:
                        violations.append(
                            f"dependency_permission_escalation:{dep.skill_id}:{','.join(p.value for p in extra_perms)}"
                        )
                        dep_status = "failed"
        checks.append(SecurityCheckRecord("permission_and_dependency", dep_status, "İzin ve bağımlılık sınırları kontrol edildi."))

        # Adım 11: Güvenilir referans ve aynı kimlik+sürüm çakışması
        trusted_ref_status = "unverified"
        if known_version_hashes and (manifest.skill_id, manifest.version) in known_version_hashes:
            if known_version_hashes[(manifest.skill_id, manifest.version)].lower() != manifest.package_sha256.lower():
                violations.append(f"version_content_conflict:{manifest.skill_id}@{manifest.version}")
                trusted_ref_status = "failed"
        if trusted_references is not None:
            expected_ref = trusted_references.get(f"{manifest.skill_id}@{manifest.version}")
            if expected_ref is None:
                trusted_ref_status = "missing_reference"
                manual_review.append("trusted_reference_missing")
            elif expected_ref.lower() != manifest.package_sha256.lower():
                violations.append("trusted_reference_mismatch")
                trusted_ref_status = "failed"
            else:
                trusted_ref_status = "verified"
        checks.append(SecurityCheckRecord("trusted_reference", trusted_ref_status, "Güvenilir hash referansı kontrol edildi."))

        # Adım 12: Nihai karantina durumu (asla APPROVED değil!)
        if violations:
            final_state = SkillQuarantineState.REJECTED
            next_action = "Güvenlik ihlallerini gidermeden paketi kabul etme."
        elif source_status != "verified_local" or license_status != "passed" or manual_review:
            final_state = SkillQuarantineState.QUARANTINED
            next_action = "Eksik kaynak/lisans doğrulaması veya manuel inceleme maddelerini tamamla."
        else:
            final_state = SkillQuarantineState.PENDING_APPROVAL
            next_action = "Açık kullanıcı onayı (Faz 3.4.3) için hazır."

        audit_ref = self._log_audit(
            "skill_security_assessed",
            {
                "skill_id": manifest.skill_id,
                "version": manifest.version,
                "package_sha256": manifest.package_sha256,
                "state": final_state.value,
                "violation_count": len(violations),
            },
        )
        total_ms = (time.perf_counter() - t0) * 1000.0
        return SkillSecurityAssessment(
            skill_id=manifest.skill_id,
            version=manifest.version,
            package_sha256=manifest.package_sha256,
            policy_version=SECURITY_POLICY_VERSION,
            source_status=source_status,
            license_status=license_status,
            integrity_status="passed",
            instruction_status=instruction_status,
            script_status=script_status,
            secret_scan_status=secret_scan_status,
            permission_status=perm_status,
            dependency_status=dep_status,
            trusted_ref_status=trusted_ref_status,
            checks=tuple(checks),
            violations=tuple(violations),
            manual_review_items=tuple(manual_review),
            quarantine_state=final_state,
            recommended_next_action=next_action,
            audit_ref=audit_ref,
            reverify_before_load=True,
            is_approved=False,
            execution_authority_granted=False,
            remote_model_calls=0,
            timings_ms={
                "structural_ms": round(struct_ms, 3),
                "hash_ms": round(pkg_timings.get("file_hash_ms", 0.0), 3),
                "instruction_ms": round(inst_ms, 3),
                "script_ms": round(script_ms, 3),
                "total_ms": round(total_ms, 3),
            },
        )
