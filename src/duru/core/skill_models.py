"""Faz 3.4.1 — Skill Manifest & Package Standard saf çekirdek modelleri (`duru.core.skill_models`).

Amaç:
    Dosya sistemi veya üst katman bağımlılığı olmadan (Core sıfır üst katman kuralı)
    Skill paket standardı veri modellerini, SemVer 2.0.0 doğrulamasını, güvenli
    SKILL.md frontmatter ayrıştırıcısını, sıkı JSON manifest doğrulamasını,
    deterministik `package_sha256` hesabını ve DAG bağımlılık doğrulamasını sağlamak.

    Bu modül Skill etkinleştirmez, onaylamaz ve yürütme yetkisi oluşturmaz.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import PermissionLevel, validate_permission

SUPPORTED_MANIFEST_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0"})

# Merkezi, test edilebilir güvenlik ve boyut sınırları
MAX_MANIFEST_BYTES: int = 256 * 1024  # 256 KiB
MAX_JSON_DEPTH: int = 12
MAX_PACKAGE_FILES: int = 200
MAX_FILE_BYTES: int = 1 * 1024 * 1024  # 1 MiB
MAX_TOTAL_PACKAGE_BYTES: int = 10 * 1024 * 1024  # 10 MiB
MAX_TEXT_LENGTH: int = 8192

_SKILL_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_TOOL_ID_RE = re.compile(r"^[a-z][a-z0-9_.:-]{1,63}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)
_VERSION_REQ_RE = re.compile(r"^(>=|<=|>|<|==|\^)?(.+)$")
_VALID_FILE_CATEGORIES: frozenset[str] = frozenset(
    {"instruction", "manifest", "script", "reference", "asset", "example", "other"}
)


class SkillManifestError(DuruError):
    """Skill manifest ayrıştırma veya yapısal doğrulama hatası."""


class SkillFrontmatterError(DuruError):
    """SKILL.md frontmatter ayrıştırma veya desteklenmeyen YAML özelliği hatası."""


class SkillDependencyError(DuruError):
    """Skill bağımlılık DAG doğrulama hatası."""


@dataclass(frozen=True, order=True)
class SemVer:
    """SemVer 2.0.0 sürüm temsili."""

    major: int
    minor: int
    patch: int
    prerelease: str = ""
    build: str = field(default="", compare=False)

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            base += f"-{self.prerelease}"
        if self.build:
            base += f"+{self.build}"
        return base


def parse_semver(raw: str) -> SemVer:
    """SemVer 2.0.0 biçimini doğrular ve ayrıştırır."""
    if not isinstance(raw, str):
        raise SkillManifestError("Sürüm değeri metin (str) olmalıdır.")
    m = _SEMVER_RE.match(raw.strip())
    if not m:
        raise SkillManifestError(f"Geçersiz SemVer 2.0.0 sürümü: {raw!r}")
    return SemVer(
        major=int(m.group(1)),
        minor=int(m.group(2)),
        patch=int(m.group(3)),
        prerelease=m.group(4) or "",
        build=m.group(5) or "",
    )


def satisfies_version_req(version_str: str, req_str: str) -> bool:
    """Basit deterministik SemVer gereksinim kontrolü (==, >=, <=, >, <, ^)."""
    ver = parse_semver(version_str)
    m = _VERSION_REQ_RE.match(req_str.strip())
    if not m:
        raise SkillDependencyError(f"Geçersiz sürüm gereksinimi: {req_str!r}")
    op = m.group(1) or "=="
    target = parse_semver(m.group(2).strip())
    v_core = (ver.major, ver.minor, ver.patch)
    t_core = (target.major, target.minor, target.patch)
    if op == "==":
        return ver == target
    if op == ">=":
        return v_core >= t_core
    if op == "<=":
        return v_core <= t_core
    if op == ">":
        return v_core > t_core
    if op == "<":
        return v_core < t_core
    if op == "^":
        return ver.major == target.major and v_core >= t_core
    raise SkillDependencyError(f"Desteklenmeyen sürüm operatörü: {op!r}")


def validate_skill_id(skill_id: str) -> str:
    if not isinstance(skill_id, str) or not _SKILL_ID_RE.match(skill_id):
        raise SkillManifestError(f"Geçersiz skill_id biçimi: {skill_id!r}")
    return skill_id


def validate_sha256_hex(value: str, label: str = "sha256") -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise SkillManifestError(f"Geçersiz {label} SHA-256 biçimi: {value!r}")
    return value.lower()


@dataclass(frozen=True)
class SkillFileEntry:
    """Paketteki tek bir dosyanın bütünlük kaydı."""

    path: str
    sha256: str
    size_bytes: int
    category: str = "other"

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path.strip():
            raise SkillManifestError("SkillFileEntry.path boş olamaz.")
        validate_sha256_hex(self.sha256, f"file:{self.path}")
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int) or self.size_bytes < 0:
            raise SkillManifestError(f"Geçersiz size_bytes: {self.size_bytes!r}")
        if self.size_bytes > MAX_FILE_BYTES:
            raise SkillManifestError(f"Dosya boyutu sınırı aşıldı ({self.path}): {self.size_bytes} > {MAX_FILE_BYTES}")
        if self.category not in _VALID_FILE_CATEGORIES:
            raise SkillManifestError(f"Geçersiz dosya kategorisi: {self.category!r}")


@dataclass(frozen=True)
class SkillDependencySpec:
    """Skill bağımlılık tanımı."""

    skill_id: str
    version_req: str

    def __post_init__(self) -> None:
        validate_skill_id(self.skill_id)
        if not isinstance(self.version_req, str) or not self.version_req.strip():
            raise SkillDependencyError("Bağımlılık version_req boş olamaz.")
        m = _VERSION_REQ_RE.match(self.version_req.strip())
        if not m:
            raise SkillDependencyError(f"Geçersiz version_req: {self.version_req!r}")
        parse_semver(m.group(2).strip())


@dataclass(frozen=True)
class SkillPackageManifest:
    """Sağlayıcıdan bağımsız, değişmez Duru.ai Skill paket manifesti.

    Not: `requested_permissions` yalnızca talep edilen izinlerdir; verilmiş yetki
    veya onay anlamına gelmez (`is_approved=False`, `execution_authority_granted=False`).
    """

    schema_version: str
    skill_id: str
    name: str
    description: str
    version: str
    source: str
    author: str
    license: str
    source_revision: str
    entrypoint: str
    files: tuple[SkillFileEntry, ...]
    package_sha256: str
    requested_permissions: tuple[PermissionLevel, ...]
    allowed_tools: tuple[str, ...]
    dependencies: tuple[SkillDependencySpec, ...]
    duru_compatibility: str
    provider_compatibility: tuple[str, ...]
    declared_approval_claim: str | None = None
    is_approved: bool = False
    execution_authority_granted: bool = False

    def __post_init__(self) -> None:
        if self.schema_version not in SUPPORTED_MANIFEST_SCHEMA_VERSIONS:
            raise SkillManifestError(f"Desteklenmeyen manifest schema_version: {self.schema_version!r}")
        validate_skill_id(self.skill_id)
        parse_semver(self.version)
        validate_sha256_hex(self.package_sha256, "package_sha256")
        for fname in ("name", "description", "source", "author", "license", "source_revision", "entrypoint", "duru_compatibility"):
            val = getattr(self, fname)
            if not isinstance(val, str) or not val.strip() or len(val) > MAX_TEXT_LENGTH:
                raise SkillManifestError(f"Geçersiz manifest alanı: {fname}")
        validated_perms = tuple(validate_permission(p) for p in self.requested_permissions)
        object.__setattr__(self, "requested_permissions", validated_perms)
        for tool in self.allowed_tools:
            if not isinstance(tool, str) or not _TOOL_ID_RE.match(tool):
                raise SkillManifestError(f"Geçersiz araç kimliği: {tool!r}")
        # Manifest kendi kendini onaylayamaz veya yürütme yetkisi veremez
        object.__setattr__(self, "is_approved", False)
        object.__setattr__(self, "execution_authority_granted", False)


@dataclass(frozen=True)
class ParsedSkillMarkdown:
    """SKILL.md belgesinin üç mantıksal bölümü."""

    metadata: dict[str, Any]
    instructions: str
    references: tuple[str, ...]


def parse_skill_frontmatter(text: str) -> ParsedSkillMarkdown:
    """SKILL.md için güvenli, sınırlı YAML frontmatter alt kümesi ayrıştırıcısı.

    Desteklenen alt küme: `key: value` skalerleri ve basit `- item` listeleri.
    Anchor (`&`), alias (`*`), özel tag (`!`) ve karmaşık YAML yapıları reddedilir.
    """
    if not isinstance(text, str) or not text.startswith("---"):
        raise SkillFrontmatterError("SKILL.md geçerli '---' frontmatter başlangıcı içermelidir.")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise SkillFrontmatterError("SKILL.md ilk satırı yalnızca '---' olmalıdır.")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise SkillFrontmatterError("SKILL.md frontmatter kapanış '---' satırı eksik.")

    meta: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in lines[1:end_idx]:
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if "\t" in raw_line:
            raise SkillFrontmatterError("Frontmatter içinde tab karakteri desteklenmez.")
        stripped = raw_line.strip()
        if any(tok in stripped for tok in ("!!", "!python", " &", " *")) or stripped.startswith(("&", "*", "!")):
            raise SkillFrontmatterError(f"Desteklenmeyen YAML özelliği reddedildi: {stripped!r}")
        if stripped.startswith("- "):
            if current_list_key is None:
                raise SkillFrontmatterError("Liste öğesi anahtar olmadan kullanılamaz.")
            meta[current_list_key].append(stripped[2:].strip().strip("\"'"))
            continue
        if ":" not in raw_line:
            raise SkillFrontmatterError(f"Geçersiz frontmatter satırı: {raw_line!r}")
        key, val = raw_line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if not key or not re.match(r"^[a-zA-Z0-9_-]+$", key):
            raise SkillFrontmatterError(f"Geçersiz frontmatter anahtarı: {key!r}")
        if key in meta:
            raise SkillFrontmatterError(f"Yinelenen frontmatter anahtarı: {key!r}")
        if val == "":
            meta[key] = []
            current_list_key = key
        else:
            if val.startswith(("{", "[", "|", ">")):
                raise SkillFrontmatterError(f"Desteklenmeyen YAML yapısı ({key}): {val!r}")
            meta[key] = val.strip("\"'")
            current_list_key = None

    for req in ("name", "description"):
        if req not in meta or not isinstance(meta[req], str) or not meta[req].strip():
            raise SkillFrontmatterError(f"SKILL.md frontmatter zorunlu alanı eksik: {req}")

    body = "\n".join(lines[end_idx + 1 :]).strip()
    refs = tuple(
        m.group(1)
        for m in re.finditer(r"`((?:references|examples|assets|scripts)/[A-Za-z0-9_./-]+)`", body)
    )
    return ParsedSkillMarkdown(metadata=meta, instructions=body, references=refs)


def _check_json_depth(obj: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise SkillManifestError(f"JSON derinlik sınırı ({MAX_JSON_DEPTH}) aşıldı.")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_json_depth(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_depth(item, depth + 1)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise SkillManifestError(f"Manifest JSON içinde tekrarlanan anahtar: {k!r}")
        out[k] = v
    return out


def _reject_non_standard_constant(val: str) -> Any:
    raise SkillManifestError(f"Standart dışı JSON değeri reddedildi: {val!r}")


def parse_manifest_json(raw_bytes: bytes) -> dict[str, Any]:
    """Sıkı JSON manifest ayrıştırıcısı (UTF-8, boyut, derinlik, yinelenen anahtar, NaN/Infinity)."""
    if len(raw_bytes) > MAX_MANIFEST_BYTES:
        raise SkillManifestError(f"Manifest boyutu sınırı aşıldı: {len(raw_bytes)} > {MAX_MANIFEST_BYTES}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SkillManifestError(f"Geçersiz UTF-8 kodlaması: {exc}") from exc
    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constant,
        )
    except json.JSONDecodeError as exc:
        raise SkillManifestError(f"Geçersiz JSON sözdizimi: {exc}") from exc
    if not isinstance(data, dict):
        raise SkillManifestError("Manifest kökü bir JSON nesnesi olmalıdır.")
    _check_json_depth(data)
    return data


def compute_canonical_package_sha256(
    *,
    schema_version: str,
    skill_id: str,
    version: str,
    entrypoint: str,
    requested_permissions: tuple[PermissionLevel, ...],
    allowed_tools: tuple[str, ...],
    dependencies: tuple[SkillDependencySpec, ...],
    files: tuple[SkillFileEntry, ...],
) -> str:
    """Sıralamadan bağımsız, döngüsel referanssız deterministik `package_sha256` hesaplar.

    Güvenlikle ilgili manifest alanları ve göreli yol + dosya SHA-256 çiftleri
    kanonik JSON (`sort_keys=True`, boşluksuz) olarak serileştirilip SHA-256 alınır.
    """
    canonical_payload = {
        "schema_version": schema_version,
        "skill_id": skill_id,
        "version": version,
        "entrypoint": entrypoint,
        "requested_permissions": sorted(p.value for p in requested_permissions),
        "allowed_tools": sorted(allowed_tools),
        "dependencies": sorted((d.skill_id, d.version_req) for d in dependencies),
        "files": sorted((f.path, f.sha256.lower(), f.size_bytes, f.category) for f in files),
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_manifest_from_dict(data: dict[str, Any]) -> SkillPackageManifest:
    """Doğrulanmış JSON sözlüğünden değişmez `SkillPackageManifest` üretir."""
    required = (
        "schema_version", "skill_id", "name", "description", "version",
        "source", "author", "license", "source_revision", "entrypoint",
        "files", "package_sha256", "requested_permissions", "allowed_tools",
        "dependencies", "duru_compatibility", "provider_compatibility",
    )
    missing = [k for k in required if k not in data]
    if missing:
        raise SkillManifestError(f"Eksik zorunlu manifest alanları: {', '.join(missing)}")

    if not isinstance(data["files"], list):
        raise SkillManifestError("'files' alanı liste olmalıdır.")
    if len(data["files"]) > MAX_PACKAGE_FILES:
        raise SkillManifestError(f"Dosya sayısı sınırı aşıldı: {len(data['files'])} > {MAX_PACKAGE_FILES}")

    file_entries: list[SkillFileEntry] = []
    seen_paths: set[str] = set()
    for item in data["files"]:
        if not isinstance(item, dict):
            raise SkillManifestError("Her dosya kaydı sözlük olmalıdır.")
        entry = SkillFileEntry(
            path=item.get("path", ""),
            sha256=item.get("sha256", ""),
            size_bytes=item.get("size_bytes", -1),
            category=item.get("category", "other"),
        )
        if entry.path in seen_paths:
            raise SkillManifestError(f"Yinelenen dosya kaydı: {entry.path!r}")
        seen_paths.add(entry.path)
        file_entries.append(entry)

    if not isinstance(data["requested_permissions"], list):
        raise SkillManifestError("'requested_permissions' liste olmalıdır.")
    if not isinstance(data["allowed_tools"], list):
        raise SkillManifestError("'allowed_tools' liste olmalıdır.")
    if not isinstance(data["dependencies"], list):
        raise SkillManifestError("'dependencies' liste olmalıdır.")
    if not isinstance(data["provider_compatibility"], list) or not all(
        isinstance(x, str) and x.strip() for x in data["provider_compatibility"]
    ):
        raise SkillManifestError("'provider_compatibility' boş olmayan metin listesi olmalıdır.")

    deps: list[SkillDependencySpec] = []
    seen_dep_ids: set[str] = set()
    for dep in data["dependencies"]:
        if not isinstance(dep, dict):
            raise SkillDependencyError("Her bağımlılık kaydı sözlük olmalıdır.")
        spec = SkillDependencySpec(
            skill_id=dep.get("skill_id", ""),
            version_req=dep.get("version_req", ""),
        )
        if spec.skill_id in seen_dep_ids:
            raise SkillDependencyError(f"Yinelenen bağımlılık kimliği: {spec.skill_id!r}")
        seen_dep_ids.add(spec.skill_id)
        deps.append(spec)

    return SkillPackageManifest(
        schema_version=data["schema_version"],
        skill_id=data["skill_id"],
        name=data["name"],
        description=data["description"],
        version=data["version"],
        source=data["source"],
        author=data["author"],
        license=data["license"],
        source_revision=data["source_revision"],
        entrypoint=data["entrypoint"],
        files=tuple(file_entries),
        package_sha256=data["package_sha256"],
        requested_permissions=tuple(validate_permission(p) for p in data["requested_permissions"]),
        allowed_tools=tuple(data["allowed_tools"]),
        dependencies=tuple(deps),
        duru_compatibility=data["duru_compatibility"],
        provider_compatibility=tuple(data["provider_compatibility"]),
        declared_approval_claim=str(data.get("approval_status")) if "approval_status" in data else None,
        is_approved=False,
        execution_authority_granted=False,
    )


def validate_dependency_dag(
    root: SkillPackageManifest,
    local_inventory: dict[str, SkillPackageManifest] | None = None,
) -> list[str]:
    """Yerel envanter üzerinden deterministik DAG bağımlılık doğrulaması yapar (indirme yapmaz)."""
    errors: list[str] = []
    inventory = dict(local_inventory or {})
    inventory[root.skill_id] = root

    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done

    def dfs(sid: str) -> None:
        state[sid] = 1
        node = inventory[sid]
        for dep in node.dependencies:
            if dep.skill_id == sid:
                errors.append(f"self_dependency:{sid}")
                continue
            if dep.skill_id not in inventory:
                errors.append(f"missing_dependency:{sid}->{dep.skill_id}")
                continue
            target = inventory[dep.skill_id]
            if not satisfies_version_req(target.version, dep.version_req):
                errors.append(
                    f"incompatible_dependency_version:{sid}->{dep.skill_id}({dep.version_req} vs {target.version})"
                )
            st = state.get(dep.skill_id, 0)
            if st == 1:
                errors.append(f"circular_dependency:{sid}->{dep.skill_id}")
            elif st == 0:
                dfs(dep.skill_id)
        state[sid] = 2

    dfs(root.skill_id)
    return errors


@dataclass(frozen=True)
class PackageValidationResult:
    """Yapısal Skill paket doğrulama sonucu (APPROVED veya yürütme yetkisi değildir)."""

    skill_id: str | None
    version: str | None
    schema_version: str | None
    structural_valid: bool
    files_valid: bool
    package_hash_valid: bool
    dependencies_valid: bool
    error_codes: tuple[str, ...]
    warnings: tuple[str, ...]
    missing_requirements: tuple[str, ...]
    requested_permissions: tuple[PermissionLevel, ...]
    verified_file_count: int
    total_package_bytes: int
    is_approved: bool = False
    execution_authority_granted: bool = False

    @property
    def is_standard_compliant(self) -> bool:
        return self.structural_valid and self.files_valid and self.package_hash_valid and self.dependencies_valid
