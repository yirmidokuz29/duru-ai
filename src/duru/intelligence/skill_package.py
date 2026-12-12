"""Faz 3.4.1 — Skill Paket Dosya Sistemi ve Bütünlük Doğrulayıcısı (`duru.intelligence.skill_package`).

Amaç:
    `duru.core.skill_models` saf doğrulama çekirdeği ile `duru.governance.path_guard`
    dosya yolu güvenliğini birleştirerek yerel bir Skill paket dizinini salt okunur
    olarak doğrulamak.

    Hiçbir betiği çalıştırmaz, arşiv açmaz, Skill etkinleştirmez ve yürütme yetkisi vermez.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any

from duru.core.skill_models import (
    MAX_FILE_BYTES,
    MAX_PACKAGE_FILES,
    MAX_TOTAL_PACKAGE_BYTES,
    PackageValidationResult,
    SkillDependencyError,
    SkillFrontmatterError,
    SkillManifestError,
    SkillPackageManifest,
    build_manifest_from_dict,
    compute_canonical_package_sha256,
    parse_manifest_json,
    parse_skill_frontmatter,
    validate_dependency_dag,
)
from duru.governance.path_guard import normalize_path

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con", "prn", "aux", "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


def _is_junction(path: Path) -> bool:
    fn = getattr(os.path, "isjunction", None)
    if callable(fn):
        try:
            return bool(fn(path))
        except OSError:
            return False
    return False


def validate_package_relative_path(raw_path: str) -> str:
    """Göreli paket dosya yolunu Windows/POSIX güvenlik kurallarına göre doğrular."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise SkillManifestError("Dosya yolu boş olamaz.")
    if raw_path.startswith(("\\\\", "//", "/", "\\")):
        raise SkillManifestError(f"Mutlak veya UNC yolu reddedildi: {raw_path!r}")
    if ":" in raw_path:
        raise SkillManifestError(f"Sürücü harfi veya Windows ADS (:) reddedildi: {raw_path!r}")
    if "\x00" in raw_path:
        raise SkillManifestError("Null bayt içeren dosya yolu reddedildi.")
    norm = raw_path.replace("\\", "/")
    parts = norm.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise SkillManifestError(f"Path traversal veya geçersiz yol segmenti reddedildi: {raw_path!r}")
        stem = part.split(".", 1)[0].lower()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise SkillManifestError(f"Ayrılmış Windows dosya adı reddedildi: {raw_path!r}")
    return norm


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise SkillManifestError(f"Dosya boyutu sınırı aşıldı: {path.name}")
            h.update(chunk)
    return h.hexdigest(), total


class SkillPackageValidator:
    """Salt okunur, deterministik Skill paket doğrulayıcısı (etkinleştirme yetkisi yok)."""

    def validate_directory(
        self,
        package_dir: Path,
        *,
        local_inventory: dict[str, SkillPackageManifest] | None = None,
    ) -> tuple[PackageValidationResult, dict[str, float]]:
        t0 = time.perf_counter()
        timings: dict[str, float] = {
            "manifest_parse_ms": 0.0,
            "file_hash_ms": 0.0,
            "package_verify_ms": 0.0,
            "total_ms": 0.0,
        }
        errors: list[str] = []
        warnings: list[str] = []
        missing_reqs: list[str] = []

        root = package_dir.resolve()
        root_norm = normalize_path(str(root))
        manifest_path = root / "skill.manifest.json"
        skill_md_path = root / "SKILL.md"

        if not manifest_path.is_file():
            missing_reqs.append("skill.manifest.json")
        if not skill_md_path.is_file():
            missing_reqs.append("SKILL.md")
        if missing_reqs:
            timings["total_ms"] = (time.perf_counter() - t0) * 1000.0
            return (
                PackageValidationResult(
                    skill_id=None,
                    version=None,
                    schema_version=None,
                    structural_valid=False,
                    files_valid=False,
                    package_hash_valid=False,
                    dependencies_valid=False,
                    error_codes=("missing_required_files",),
                    warnings=(),
                    missing_requirements=tuple(missing_reqs),
                    requested_permissions=(),
                    verified_file_count=0,
                    total_package_bytes=0,
                ),
                timings,
            )

        # 1. Manifest JSON + SKILL.md ayrıştırma
        tp0 = time.perf_counter()
        try:
            raw_manifest = parse_manifest_json(manifest_path.read_bytes())
            manifest = build_manifest_from_dict(raw_manifest)
        except (SkillManifestError, SkillDependencyError, ValueError, OSError) as exc:
            timings["manifest_parse_ms"] = (time.perf_counter() - tp0) * 1000.0
            timings["total_ms"] = (time.perf_counter() - t0) * 1000.0
            return (
                PackageValidationResult(
                    skill_id=None,
                    version=None,
                    schema_version=None,
                    structural_valid=False,
                    files_valid=False,
                    package_hash_valid=False,
                    dependencies_valid=False,
                    error_codes=(f"manifest_error:{exc}",),
                    warnings=(),
                    missing_requirements=(),
                    requested_permissions=(),
                    verified_file_count=0,
                    total_package_bytes=0,
                ),
                timings,
            )

        if manifest.declared_approval_claim is not None:
            warnings.append("Manifestin kendi beyan ettiği approval_status yoksayıldı; gerçek onay değildir.")

        try:
            parsed_md = parse_skill_frontmatter(skill_md_path.read_text(encoding="utf-8"))
        except (SkillFrontmatterError, OSError, UnicodeDecodeError) as exc:
            errors.append(f"frontmatter_error:{exc}")
            parsed_md = None

        if parsed_md is not None:
            if parsed_md.metadata.get("name") != manifest.name:
                errors.append("metadata_mismatch:name")
            if parsed_md.metadata.get("description") != manifest.description:
                errors.append("metadata_mismatch:description")
            if "skill_id" in parsed_md.metadata and parsed_md.metadata["skill_id"] != manifest.skill_id:
                errors.append("metadata_mismatch:skill_id")

        timings["manifest_parse_ms"] = (time.perf_counter() - tp0) * 1000.0

        # 2. Dosya yolu güvenliği, symlink/junction kontrolü ve SHA-256 doğrulama
        th0 = time.perf_counter()
        declared_lower: set[str] = set()
        declared_norm: dict[str, Any] = {}
        files_valid = True
        total_bytes = 0
        verified_count = 0

        for fentry in manifest.files:
            try:
                norm_rel = validate_package_relative_path(fentry.path)
            except SkillManifestError as exc:
                errors.append(f"path_security_error:{exc}")
                files_valid = False
                continue
            low = norm_rel.lower()
            if low in declared_lower:
                errors.append(f"case_collision_path:{norm_rel}")
                files_valid = False
                continue
            declared_lower.add(low)
            declared_norm[norm_rel] = fentry

            target = root / norm_rel
            # Üst dizinler dahil symlink / junction kontrolü
            cur = root
            escaped = False
            for part in norm_rel.split("/"):
                cur = cur / part
                if cur.is_symlink() or _is_junction(cur):
                    errors.append(f"symlink_or_junction_rejected:{norm_rel}")
                    files_valid = False
                    escaped = True
                    break
            if escaped:
                continue
            if not target.is_file():
                errors.append(f"missing_declared_file:{norm_rel}")
                files_valid = False
                continue
            resolved_target = target.resolve()
            if not resolved_target.is_relative_to(root):
                errors.append(f"path_escape_rejected:{norm_rel}")
                files_valid = False
                continue
            try:
                actual_hash, actual_size = _sha256_file(target)
            except (SkillManifestError, OSError) as exc:
                errors.append(f"file_read_error:{exc}")
                files_valid = False
                continue
            total_bytes += actual_size
            if total_bytes > MAX_TOTAL_PACKAGE_BYTES:
                errors.append("total_package_size_exceeded")
                files_valid = False
                break
            if actual_hash != fentry.sha256.lower() or actual_size != fentry.size_bytes:
                errors.append(f"file_hash_mismatch:{norm_rel}")
                files_valid = False
            else:
                verified_count += 1

        # Diskte olup manifestte bildirilmeyen dosyaları tespit et
        disk_files: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dp = Path(dirpath)
            for dname in list(dirnames):
                dpath = dp / dname
                if dpath.is_symlink() or _is_junction(dpath):
                    errors.append(f"symlink_or_junction_dir:{dname}")
                    files_valid = False
                    dirnames.remove(dname)
            for fname in filenames:
                fpath = dp / fname
                rel = fpath.relative_to(root).as_posix()
                if rel == "skill.manifest.json":
                    continue
                if fpath.is_symlink() or _is_junction(fpath):
                    errors.append(f"symlink_or_junction_rejected:{rel}")
                    files_valid = False
                    continue
                disk_files.append(rel)
                if rel not in declared_norm:
                    errors.append(f"undeclared_file:{rel}")
                    files_valid = False

        if len(disk_files) > MAX_PACKAGE_FILES:
            errors.append("max_package_files_exceeded")
            files_valid = False

        timings["file_hash_ms"] = (time.perf_counter() - th0) * 1000.0

        # 3. Paket geneli deterministik package_sha256 ve DAG bağımlılık doğrulaması
        tv0 = time.perf_counter()
        expected_pkg_hash = compute_canonical_package_sha256(
            schema_version=manifest.schema_version,
            skill_id=manifest.skill_id,
            version=manifest.version,
            entrypoint=manifest.entrypoint,
            requested_permissions=manifest.requested_permissions,
            allowed_tools=manifest.allowed_tools,
            dependencies=manifest.dependencies,
            files=manifest.files,
        )
        package_hash_valid = expected_pkg_hash == manifest.package_sha256.lower()
        if not package_hash_valid:
            errors.append("package_sha256_mismatch")

        dep_errors = validate_dependency_dag(manifest, local_inventory)
        dependencies_valid = not dep_errors
        errors.extend(dep_errors)

        structural_valid = not any(
            e.startswith(("manifest_error:", "frontmatter_error:", "metadata_mismatch:")) for e in errors
        )
        timings["package_verify_ms"] = (time.perf_counter() - tv0) * 1000.0
        timings["total_ms"] = (time.perf_counter() - t0) * 1000.0

        return (
            PackageValidationResult(
                skill_id=manifest.skill_id,
                version=manifest.version,
                schema_version=manifest.schema_version,
                structural_valid=structural_valid,
                files_valid=files_valid,
                package_hash_valid=package_hash_valid,
                dependencies_valid=dependencies_valid,
                error_codes=tuple(errors),
                warnings=tuple(warnings),
                missing_requirements=tuple(missing_reqs),
                requested_permissions=manifest.requested_permissions,
                verified_file_count=verified_count,
                total_package_bytes=total_bytes,
                is_approved=False,
                execution_authority_granted=False,
            ),
            timings,
        )
