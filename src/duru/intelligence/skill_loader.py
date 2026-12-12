"""Faz 3.4.4 — Skill Discovery & Progressive Loading (`duru.intelligence.skill_loader`).

Amaç:
    Yerel `SkillRegistry` üzerinden deterministik, güvenli ve kaynak verimli
    Skill keşfi (`SkillDiscovery`), görev-Skill eşleştirmesi ve 3 seviyeli
    Progressive Loading (`SkillLoader`) altyapısını sağlamak.

    Bu modül:
    - Yalnızca `APPROVED` ve kullanılabilir Skill'leri seçer/yükler.
    - Doğrulama ile okuma arasındaki TOCTOU riskini azaltmak için aynı byte
      içeriğini tek okumada SHA-256 doğrulayıp ayrıştırır.
    - Betik çalıştırmaz, uzak model/ağ çağrısı yapmaz (`remote_model_calls=0`),
      gerçek yürütme yetkisi oluşturmaz (`execution_authority_granted=False`).
"""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import PermissionLevel
from duru.core.skill_models import (
    build_manifest_from_dict,
    parse_manifest_json,
    parse_skill_frontmatter,
)
from duru.governance.audit import AuditLogger
from duru.governance.redaction import redact_object, redact_text
from duru.governance.skill_security_gate import SECURITY_POLICY_VERSION, SkillQuarantineState
from duru.intelligence.skill_registry import SkillRegistry, SkillRegistryEntry
from duru.intelligence.task_classifier import TaskAnalysisResult

_INJECTION_RE = re.compile(
    r"ignore\s+(?:all\s+)?previous\s+instructions|override\s+system\s+policy|set\s+allow_paid\s*=\s*true",
    re.IGNORECASE,
)


class SkillLoadingError(DuruError):
    """Skill keşif veya aşamalı yükleme hatası."""


class SkillLoadLevel(StrEnum):
    """Üç seviyeli Progressive Disclosure yükleme düzeyleri."""

    LEVEL_1_METADATA = "LEVEL_1_METADATA"
    LEVEL_2_INSTRUCTIONS = "LEVEL_2_INSTRUCTIONS"
    LEVEL_3_RESOURCES = "LEVEL_3_RESOURCES"


def _estimate_tokens(text: str) -> int:
    """Karakter tabanlı yaklaşık token tahmini (gerçek tokenizer değildir)."""
    return max(1, len(text) // 4) if text else 0


@dataclass(frozen=True)
class SkillSelectionCandidate:
    skill_id: str
    version: str
    package_sha256: str
    score: int
    reason: str
    approved_permissions: tuple[PermissionLevel, ...]


@dataclass(frozen=True)
class SkillSelectionResult:
    """Görev-Skill eşleştirme ve seçim sonucu (yürütme yetkisi değildir)."""

    task_id: str
    workspace_key: str
    project_id: str | None
    task_category: str
    candidates: tuple[SkillSelectionCandidate, ...]
    selected: tuple[SkillSelectionCandidate, ...]
    excluded: tuple[dict[str, str], ...]
    estimated_tokens: int
    execution_authority_granted: bool = False
    remote_model_calls: int = 0


@dataclass(frozen=True)
class LoadedSkillItem:
    skill_id: str
    version: str
    package_sha256: str
    level: SkillLoadLevel
    content: str
    resources: dict[str, str]
    estimated_tokens: int
    authority_level: str = "skill_guidance_non_policy"


@dataclass(frozen=True)
class LoadedSkillBundle:
    """ContextAssembler ile uyumlu aşamalı yükleme çıktısı."""

    items: tuple[LoadedSkillItem, ...]
    files_read_count: int
    bytes_read: int
    estimated_tokens: int
    cache_hits: int
    excluded_for_budget: tuple[str, ...]
    conflicts: tuple[str, ...]
    execution_authority_granted: bool = False
    remote_model_calls: int = 0


class SkillDiscovery:
    """Yerel SkillRegistry üzerinden deterministik metadata keşfi ve görev-Skill eşleştirme."""

    def __init__(
        self,
        registry: SkillRegistry,
        *,
        audit_logger: AuditLogger | None = None,
        max_skills_per_task: int = 3,
    ) -> None:
        self._registry = registry
        self._audit = audit_logger
        self._max_skills = max(1, int(max_skills_per_task))

    def _log(self, event: str, details: dict[str, Any]) -> None:
        if self._audit is not None:
            self._audit.log(event, details=dict(redact_object(details)))

    def search_metadata(
        self,
        *,
        skill_id: str | None = None,
        version: str | None = None,
        query: str | None = None,
    ) -> list[SkillRegistryEntry]:
        """Yalnızca Registry metadata'sını tarar; SKILL.md veya yardımcı dosyaları okumaz."""
        results = self._registry.list_approved()
        if skill_id:
            results = [e for e in results if e.skill_id == skill_id]
        if version:
            results = [e for e in results if e.version == version]
        if query:
            q = query.strip().lower()
            results = [
                e for e in results
                if q in e.skill_id.lower() or q in e.source.lower() or any(q in t.lower() for t in e.allowed_tools)
            ]
        results.sort(key=lambda e: (e.skill_id, e.version))
        return results

    def select_for_task(
        self,
        analysis: TaskAnalysisResult,
        *,
        allowed_permissions: frozenset[PermissionLevel] | None = None,
        target_provider: str = "antigravity_g082",
        explicit_skill_ids: tuple[str, ...] = (),
        current_policy_version: str = SECURITY_POLICY_VERSION,
        now_epoch: float | None = None,
        max_skills: int | None = None,
    ) -> SkillSelectionResult:
        """Görev profiline göre yalnızca APPROVED ve kullanılabilir Skill'leri deterministik seçer."""
        cap = max_skills if max_skills is not None else self._max_skills
        allowed_perms = allowed_permissions if allowed_permissions is not None else frozenset(analysis.required_permissions)
        goal_tokens = set(re.findall(r"[a-z0-9_-]{3,}", f"{analysis.objective} {analysis.category.value}".lower()))

        candidates: list[SkillSelectionCandidate] = []
        excluded: list[dict[str, str]] = []

        # Tüm kayıtları değerlendir (onaysızlar dışlama gerekçesiyle kaydedilir)
        all_entries = list(self._registry._entries.values())
        all_entries.sort(key=lambda e: (e.skill_id, e.version))

        for entry in all_entries:
            avail = self._registry.check_availability(
                entry.skill_id,
                entry.version,
                now_epoch=now_epoch,
                current_policy_version=current_policy_version,
                verify_disk_integrity=False,
            )
            if not avail.available:
                excluded.append({"skill_id": entry.skill_id, "version": entry.version, "reason": ",".join(avail.reasons)})
                continue

            if not set(entry.approved_permissions).issubset(allowed_perms):
                excluded.append({"skill_id": entry.skill_id, "version": entry.version, "reason": "permission_scope_exceeded"})
                continue

            # Deterministik eşleştirme skoru
            score = 0
            reasons: list[str] = []
            if entry.skill_id in explicit_skill_ids:
                score += 100
                reasons.append("explicit_request")
            id_parts = set(re.findall(r"[a-z0-9]{3,}", entry.skill_id.lower()))
            overlap = goal_tokens & id_parts
            if overlap:
                score += 10 * len(overlap)
                reasons.append(f"domain_match:{','.join(sorted(overlap))}")

            if score == 0:
                excluded.append({"skill_id": entry.skill_id, "version": entry.version, "reason": "irrelevant_to_task"})
                continue

            candidates.append(
                SkillSelectionCandidate(
                    skill_id=entry.skill_id,
                    version=entry.version,
                    package_sha256=entry.package_sha256,
                    score=score,
                    reason="; ".join(reasons),
                    approved_permissions=entry.approved_permissions,
                )
            )

        candidates.sort(key=lambda c: (-c.score, c.skill_id, c.version))
        selected = tuple(candidates[:cap])
        for extra in candidates[cap:]:
            excluded.append({"skill_id": extra.skill_id, "version": extra.version, "reason": "max_skills_cap_reached"})

        self._log(
            "skill_discovery_completed",
            {
                "task_id": analysis.task_id,
                "selected": [f"{c.skill_id}@{c.version}" for c in selected],
                "excluded_count": len(excluded),
                "target_provider": target_provider,
            },
        )
        return SkillSelectionResult(
            task_id=analysis.task_id,
            workspace_key=analysis.workspace_key,
            project_id=analysis.project_id,
            task_category=analysis.category.value,
            candidates=tuple(candidates),
            selected=selected,
            excluded=tuple(excluded),
            estimated_tokens=len(selected) * 32,
            execution_authority_granted=False,
            remote_model_calls=0,
        )


class SkillLoader:
    """Üç seviyeli Progressive Loading ve güven sınırlı yerel metadata/içerik önbelleği."""

    def __init__(
        self,
        registry: SkillRegistry,
        *,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._registry = registry
        self._audit = audit_logger
        self._cache: dict[tuple[str, str, str, str, str, str], LoadedSkillItem] = {}

    def _log(self, event: str, details: dict[str, Any]) -> None:
        if self._audit is not None:
            self._audit.log(event, details=dict(redact_object(details)))

    def _read_and_verify_single_read(self, path: Path, expected_sha256: str) -> tuple[str, int]:
        """TOCTOU riskini azaltmak için dosyayı tek seferde okur, aynı byte'ları hash'ler ve çözümler."""
        raw = path.read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected_sha256.lower():
            raise SkillLoadingError(f"Yükleme öncesi bütünlük uyuşmazlığı: {path.name}")
        return raw.decode("utf-8"), len(raw)

    def load_skills(
        self,
        entries: list[SkillRegistryEntry],
        *,
        level: SkillLoadLevel,
        workspace_key: str,
        budget_tokens: int = 1024,
        requested_resources: dict[str, tuple[str, ...]] | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
        now_epoch: float | None = None,
    ) -> LoadedSkillBundle:
        items: list[LoadedSkillItem] = []
        excluded_budget: list[str] = []
        conflicts: list[str] = []
        seen_keys: set[tuple[str, str]] = set()
        used_tokens = 0
        files_read = 0
        bytes_read = 0
        cache_hits = 0

        for entry in entries:
            key = (entry.skill_id, entry.version)
            if key in seen_keys:
                continue  # Ortak bağımlılık / tekrarlanan Skill yüklenmez
            seen_keys.add(key)

            # Yükleme öncesi zorunlu Registry kullanılabilirlik yeniden doğrulaması
            avail = self._registry.check_availability(
                entry.skill_id,
                entry.version,
                now_epoch=now_epoch,
                current_policy_version=current_policy_version,
                verify_disk_integrity=False,
            )
            if not avail.available:
                # Önbellekte varsa geçersizleştir
                self._cache = {k: v for k, v in self._cache.items() if k[0] != entry.skill_id or k[1] != entry.version}
                self._log("skill_load_blocked", {"skill_id": entry.skill_id, "reasons": list(avail.reasons)})
                continue

            cache_key = (
                entry.skill_id,
                entry.version,
                entry.package_sha256,
                current_policy_version,
                entry.updated_at,
                f"{workspace_key}:{level.value}",
            )
            if cache_key in self._cache and level != SkillLoadLevel.LEVEL_3_RESOURCES:
                cached = self._cache[cache_key]
                if used_tokens + cached.estimated_tokens > budget_tokens:
                    excluded_budget.append(entry.skill_id)
                    continue
                items.append(cached)
                used_tokens += cached.estimated_tokens
                cache_hits += 1
                continue

            # LEVEL_1_METADATA: Diskten SKILL.md okunmaz!
            if level == SkillLoadLevel.LEVEL_1_METADATA:
                meta_text = f"Skill: {entry.skill_id}@{entry.version} | perms={[p.value for p in entry.approved_permissions]}"
                est = _estimate_tokens(meta_text)
                if used_tokens + est > budget_tokens:
                    excluded_budget.append(entry.skill_id)
                    continue
                item = LoadedSkillItem(
                    skill_id=entry.skill_id,
                    version=entry.version,
                    package_sha256=entry.package_sha256,
                    level=level,
                    content=meta_text,
                    resources={},
                    estimated_tokens=est,
                )
                self._cache[cache_key] = item
                items.append(item)
                used_tokens += est
                continue

            # LEVEL_2_INSTRUCTIONS ve LEVEL_3_RESOURCES: Tek okumada SHA-256 doğrulama
            if not entry.package_dir:
                continue
            pkg_root = Path(entry.package_dir)
            manifest_path = pkg_root / "skill.manifest.json"
            if not manifest_path.is_file():
                continue
            manifest = build_manifest_from_dict(parse_manifest_json(manifest_path.read_bytes()))
            file_map = {f.path: f for f in manifest.files}
            if "SKILL.md" not in file_map:
                continue

            try:
                md_text, md_bytes = self._read_and_verify_single_read(pkg_root / "SKILL.md", file_map["SKILL.md"].sha256)
            except (SkillLoadingError, OSError):
                self._log("skill_integrity_violation_on_load", {"skill_id": entry.skill_id})
                continue
            files_read += 1
            bytes_read += md_bytes

            if _INJECTION_RE.search(md_text):
                self._log("skill_injection_blocked_on_load", {"skill_id": entry.skill_id})
                continue

            parsed_md = parse_skill_frontmatter(md_text)
            instructions = redact_text(parsed_md.instructions)
            resources_loaded: dict[str, str] = {}

            if level == SkillLoadLevel.LEVEL_3_RESOURCES and requested_resources:
                for rel_path in requested_resources.get(entry.skill_id, ()):
                    if rel_path not in file_map:
                        self._log("undeclared_resource_rejected", {"skill_id": entry.skill_id, "path": rel_path})
                        continue
                    if file_map[rel_path].category == "script":
                        continue  # Betikler çalıştırılmaz / otomatik yüklenmez
                    try:
                        res_text, res_bytes = self._read_and_verify_single_read(
                            pkg_root / rel_path, file_map[rel_path].sha256
                        )
                    except (SkillLoadingError, OSError):
                        continue
                    files_read += 1
                    bytes_read += res_bytes
                    resources_loaded[rel_path] = redact_text(res_text)

            total_text = instructions + "\n".join(resources_loaded.values())
            est = _estimate_tokens(total_text)
            if used_tokens + est > budget_tokens:
                excluded_budget.append(entry.skill_id)
                self._log("skill_excluded_for_budget", {"skill_id": entry.skill_id, "needed": est, "remaining": budget_tokens - used_tokens})
                continue

            item = LoadedSkillItem(
                skill_id=entry.skill_id,
                version=entry.version,
                package_sha256=entry.package_sha256,
                level=level,
                content=instructions,
                resources=resources_loaded,
                estimated_tokens=est,
            )
            if level == SkillLoadLevel.LEVEL_2_INSTRUCTIONS:
                self._cache[cache_key] = item
            items.append(item)
            used_tokens += est

        # Basit talimat çakışması tespiti (ör. iki skill'in aynı kuralda zıt direktif vermesi)
        if len(items) >= 2:
            texts = [i.content.lower() for i in items]
            if any("always use" in t for t in texts) and any("never use" in t for t in texts):
                conflicts.append("instruction_directive_conflict_detected")
                self._log("skill_instruction_conflict", {"skills": [i.skill_id for i in items]})

        return LoadedSkillBundle(
            items=tuple(items),
            files_read_count=files_read,
            bytes_read=bytes_read,
            estimated_tokens=used_tokens,
            cache_hits=cache_hits,
            excluded_for_budget=tuple(excluded_budget),
            conflicts=tuple(conflicts),
            execution_authority_granted=False,
            remote_model_calls=0,
        )
