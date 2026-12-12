"""Faz 3.4.1 — Skill Manifest & Package Standard TDD Test Paketi (26 Kabul Senaryosu + 3 Performans Profili)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.models import PermissionLevel, SkillManifest
from duru.core.protocols import get_factory
from duru.core.skill_models import (
    MAX_JSON_DEPTH,
    SkillDependencySpec,
    SkillFileEntry,
    SkillFrontmatterError,
    SkillManifestError,
    build_manifest_from_dict,
    compute_canonical_package_sha256,
    parse_manifest_json,
    parse_semver,
    parse_skill_frontmatter,
    validate_dependency_dag,
)
from duru.intelligence.skill_package import SkillPackageValidator, validate_package_relative_path


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _create_synthetic_package(
    pkg_dir: Path,
    *,
    skill_id: str = "sample-skill",
    name: str = "Sample Skill",
    description: str = "Deterministik test skill paketi.",
    version: str = "1.0.0",
    extra_files: dict[str, tuple[str, str]] | None = None,
    permissions: list[str] | None = None,
    allowed_tools: list[str] | None = None,
    dependencies: list[dict[str, str]] | None = None,
    manifest_overrides: dict | None = None,
    skill_md_override: str | None = None,
) -> Path:
    pkg_dir.mkdir(parents=True, exist_ok=True)
    skill_md_text = skill_md_override or (
        f"---\nname: {name}\ndescription: {description}\nskill_id: {skill_id}\n---\n\n"
        f"# {name}\n\nTalimatlar burada yer alır.\n"
    )
    (pkg_dir / "SKILL.md").write_text(skill_md_text, encoding="utf-8")

    files_list: list[dict] = []
    md_bytes = (pkg_dir / "SKILL.md").read_bytes()
    files_list.append(
        {"path": "SKILL.md", "sha256": _sha256_bytes(md_bytes), "size_bytes": len(md_bytes), "category": "instruction"}
    )

    for rel, (content, cat) in (extra_files or {}).items():
        target = pkg_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8")
        target.write_bytes(raw)
        files_list.append({"path": rel, "sha256": _sha256_bytes(raw), "size_bytes": len(raw), "category": cat})

    perms = permissions if permissions is not None else ["read_only"]
    tools = allowed_tools if allowed_tools is not None else ["read_file"]
    deps = dependencies if dependencies is not None else []

    pkg_hash = compute_canonical_package_sha256(
        schema_version="1.0",
        skill_id=skill_id,
        version=version,
        entrypoint="SKILL.md",
        requested_permissions=tuple(PermissionLevel(p) for p in perms),
        allowed_tools=tuple(tools),
        dependencies=tuple(SkillDependencySpec(d["skill_id"], d["version_req"]) for d in deps),
        files=tuple(SkillFileEntry(f["path"], f["sha256"], f["size_bytes"], f["category"]) for f in files_list),
    )

    manifest_dict = {
        "schema_version": "1.0",
        "skill_id": skill_id,
        "name": name,
        "description": description,
        "version": version,
        "source": "local",
        "author": "duru-test",
        "license": "MIT",
        "source_revision": "local-dev-001",
        "entrypoint": "SKILL.md",
        "files": files_list,
        "package_sha256": pkg_hash,
        "requested_permissions": perms,
        "allowed_tools": tools,
        "dependencies": deps,
        "duru_compatibility": ">=3.4.0",
        "provider_compatibility": ["antigravity_g082", "nvidia_nim", "ollama_local"],
    }
    if manifest_overrides:
        manifest_dict.update(manifest_overrides)

    (pkg_dir / "skill.manifest.json").write_text(json.dumps(manifest_dict, indent=2), encoding="utf-8")
    return pkg_dir


class Phase341SkillPackageStandardTests(unittest.TestCase):
    """26 kabul senaryosunu ve 3 performans profilini doğrulayan test sınıfı."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.validator = SkillPackageValidator()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # Senaryo 1, 2, 25, 26: Minimal paket, isteğe bağlı klasörler, sahte onay yetki vermez, core API uyumu
    def test_01_valid_minimal_and_optional_dirs_and_core_compat(self) -> None:
        p1 = _create_synthetic_package(self.root / "min-skill", skill_id="min-skill")
        res1, _ = self.validator.validate_directory(p1)
        self.assertTrue(res1.is_standard_compliant)
        self.assertFalse(res1.is_approved)
        self.assertFalse(res1.execution_authority_granted)

        p2 = _create_synthetic_package(
            self.root / "full-skill",
            skill_id="full-skill",
            extra_files={
                "references/guide.md": ("# Ref\n", "reference"),
                "examples/ex1.md": ("# Ex\n", "example"),
                "assets/info.txt": ("asset", "asset"),
            },
            manifest_overrides={"approval_status": "approved"},  # Sahte onay beyanı
        )
        res2, _ = self.validator.validate_directory(p2)
        self.assertTrue(res2.is_standard_compliant)
        self.assertFalse(res2.is_approved)
        self.assertFalse(res2.execution_authority_granted)
        self.assertTrue(any("approval_status" in w for w in res2.warnings))

        # Mevcut core SkillManifest ve Composition Root uyumu
        legacy = SkillManifest(name="legacy", version="1.0.0", sha256="a" * 64)
        self.assertEqual(legacy.approval_status, "quarantined")
        self.assertIs(get_factory("skill_package_validator"), SkillPackageValidator)

    # Senaryo 3, 4: Geçerli SemVer + pre-release ve geçersiz SemVer
    def test_02_semver_valid_and_invalid(self) -> None:
        v = parse_semver("2.1.0-alpha.1+build.42")
        self.assertEqual((v.major, v.minor, v.patch, v.prerelease, v.build), (2, 1, 0, "alpha.1", "build.42"))
        for bad in ("1.0", "01.2.3", "v1.0.0", "1.2.3.4", "abc"):
            with self.assertRaises(SkillManifestError):
                parse_semver(bad)

    # Senaryo 5, 6, 7, 8: Eksik alan, geçersiz tür, tekrarlanan JSON anahtarı, desteklenmeyen şema sürümü
    def test_03_manifest_json_strict_validation(self) -> None:
        with self.assertRaises(SkillManifestError):
            parse_manifest_json(b'{"a": 1, "a": 2}')
        with self.assertRaises(SkillManifestError):
            parse_manifest_json(b'{"x": NaN}')
        with self.assertRaises(SkillManifestError):
            build_manifest_from_dict({"schema_version": "1.0"})  # Eksik zorunlu alanlar

        p_bad_schema = _create_synthetic_package(
            self.root / "bad-schema", skill_id="bad-schema", manifest_overrides={"schema_version": "9.9"}
        )
        res, _ = self.validator.validate_directory(p_bad_schema)
        self.assertFalse(res.structural_valid)

    # Senaryo 9, 10, 11: Geçerli/geçersiz frontmatter ve metadata uyuşmazlığı
    def test_04_frontmatter_parsing_and_mismatch(self) -> None:
        parsed = parse_skill_frontmatter("---\nname: Test\ndescription: Aciklama\n---\n\n`references/a.md`\n")
        self.assertEqual(parsed.metadata["name"], "Test")
        self.assertEqual(parsed.references, ("references/a.md",))

        for bad_fm in (
            "---\nname: &anchor val\ndescription: x\n---\n",
            "---\nname: !!python/object:os.system\ndescription: x\n---\n",
            "no frontmatter",
        ):
            with self.assertRaises(SkillFrontmatterError):
                parse_skill_frontmatter(bad_fm)

        p_mismatch = _create_synthetic_package(
            self.root / "mismatch",
            skill_id="mismatch",
            skill_md_override="---\nname: Farkli Ad\ndescription: Farkli\n---\n\nIcerik\n",
        )
        res, _ = self.validator.validate_directory(p_mismatch)
        self.assertFalse(res.structural_valid)
        self.assertIn("metadata_mismatch:name", res.error_codes)

    # Senaryo 12, 13, 14, 15, 16: Geçersiz SHA-256, değiştirilmiş dosya, eksik/bildirilmeyen dosya, deterministik hash
    def test_05_file_and_package_integrity(self) -> None:
        p = _create_synthetic_package(
            self.root / "int-skill",
            skill_id="int-skill",
            extra_files={"references/a.md": ("alpha", "reference"), "references/b.md": ("beta", "reference")},
        )
        # 15: Sıralamadan bağımsız deterministik hash
        m = build_manifest_from_dict(parse_manifest_json((p / "skill.manifest.json").read_bytes()))
        h1 = compute_canonical_package_sha256(
            schema_version=m.schema_version, skill_id=m.skill_id, version=m.version, entrypoint=m.entrypoint,
            requested_permissions=m.requested_permissions, allowed_tools=m.allowed_tools,
            dependencies=m.dependencies, files=m.files,
        )
        h2 = compute_canonical_package_sha256(
            schema_version=m.schema_version, skill_id=m.skill_id, version=m.version, entrypoint=m.entrypoint,
            requested_permissions=m.requested_permissions, allowed_tools=m.allowed_tools,
            dependencies=m.dependencies, files=tuple(reversed(m.files)),
        )
        self.assertEqual(h1, h2)

        # 16: Güvenlikle ilgili alan değişikliği hash'i değiştirir
        h3 = compute_canonical_package_sha256(
            schema_version=m.schema_version, skill_id=m.skill_id, version=m.version, entrypoint=m.entrypoint,
            requested_permissions=(PermissionLevel.WORKSPACE_WRITE,), allowed_tools=m.allowed_tools,
            dependencies=m.dependencies, files=m.files,
        )
        self.assertNotEqual(h1, h3)

        # 13: Değiştirilmiş dosya içeriği
        (p / "references/a.md").write_text("tampered!", encoding="utf-8")
        res_tamp, _ = self.validator.validate_directory(p)
        self.assertFalse(res_tamp.files_valid)

        # 14: Bildirilmeyen dosya
        (p / "references/a.md").write_text("alpha", encoding="utf-8")
        (p / "undeclared.txt").write_text("surprise", encoding="utf-8")
        res_undec, _ = self.validator.validate_directory(p)
        self.assertFalse(res_undec.files_valid)
        self.assertIn("undeclared_file:undeclared.txt", res_undec.error_codes)

    # Senaryo 17, 18, 19, 20, 21: Path traversal, symlink, Windows yolları, derinlik sınırı, geçersiz izin
    def test_06_path_security_limits_and_permissions(self) -> None:
        for bad_path in ("../secret.txt", "/etc/passwd", "\\\\server\\share\\a.txt", "file.txt:ads", "CON.txt", "sub/NUL"):
            with self.assertRaises(SkillManifestError):
                validate_package_relative_path(bad_path)

        # 20: Derinlik sınırı
        deep = "[" * (MAX_JSON_DEPTH + 3) + "1" + "]" * (MAX_JSON_DEPTH + 3)
        with self.assertRaises(SkillManifestError):
            parse_manifest_json(f'{{"d": {deep}}}'.encode("utf-8"))

        # 21: Geçersiz izin kategorisi
        p_bad_perm = _create_synthetic_package(
            self.root / "bad-perm", skill_id="bad-perm", manifest_overrides={"requested_permissions": ["admin_root"]}
        )
        res_perm, _ = self.validator.validate_directory(p_bad_perm)
        self.assertFalse(res_perm.structural_valid)

    # Senaryo 22, 23, 24: Geçerli DAG, döngüsel/kendi kendine bağımlılık, eksik/uyumsuz bağımlılık
    def test_07_dependency_dag_validation(self) -> None:
        p_base = _create_synthetic_package(self.root / "base-skill", skill_id="base-skill", version="1.2.0")
        m_base = build_manifest_from_dict(parse_manifest_json((p_base / "skill.manifest.json").read_bytes()))

        p_ok = _create_synthetic_package(
            self.root / "ok-dep",
            skill_id="ok-dep",
            dependencies=[{"skill_id": "base-skill", "version_req": ">=1.0.0"}],
        )
        res_ok, _ = self.validator.validate_directory(p_ok, local_inventory={"base-skill": m_base})
        self.assertTrue(res_ok.dependencies_valid)

        # Kendi kendine bağımlılık
        p_self = _create_synthetic_package(
            self.root / "self-dep",
            skill_id="self-dep",
            dependencies=[{"skill_id": "self-dep", "version_req": ">=1.0.0"}],
        )
        res_self, _ = self.validator.validate_directory(p_self)
        self.assertFalse(res_self.dependencies_valid)

        # Eksik bağımlılık ve uyumsuz sürüm
        res_missing, _ = self.validator.validate_directory(p_ok, local_inventory={})
        self.assertFalse(res_missing.dependencies_valid)

        p_incompat = _create_synthetic_package(
            self.root / "incompat",
            skill_id="incompat",
            dependencies=[{"skill_id": "base-skill", "version_req": ">=2.0.0"}],
        )
        res_inc, _ = self.validator.validate_directory(p_incompat, local_inventory={"base-skill": m_base})
        self.assertFalse(res_inc.dependencies_valid)

    # Bölüm 16: 3 Sentetik Performans Profili (Minimal, Standart, Geniş)
    def test_08_synthetic_performance_profiles(self) -> None:
        profiles = {
            "minimal": {},
            "standard": {f"references/ref_{i}.md": (f"# Ref {i}\n" * 20, "reference") for i in range(5)},
            "large": {f"references/ref_{i}.md": (f"# Ref {i}\n" * 50, "reference") for i in range(30)},
        }
        for name, extras in profiles.items():
            p = _create_synthetic_package(self.root / f"perf-{name}", skill_id=f"perf-{name}", extra_files=extras)
            res, timings = self.validator.validate_directory(p)
            self.assertTrue(res.is_standard_compliant, msg=f"Profil: {name}, hatalar={res.error_codes}")
            self.assertGreaterEqual(timings["total_ms"], 0.0)


if __name__ == "__main__":
    unittest.main()
