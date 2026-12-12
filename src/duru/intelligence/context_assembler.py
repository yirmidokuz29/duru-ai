"""Faz 3.3.2 — Context Assembly & Memory Retrieval (`duru.intelligence.context_assembler`).

Amaç:
    `TaskAnalysisResult` ve 5 hafıza katmanı (AI-Memory V2, Working, Project,
    Episodic, Knowledge) üzerinden sağlayıcıdan bağımsız, Progressive Disclosure
    ve bütçe sınırlarına uyan, izole ve salt okunur görev bağlamı derlemek.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import TaskEnvelope
from duru.data.ai_memory_reader import AiMemoryError, AiMemoryV2Reader
from duru.data.episodic_memory import EpisodicMemoryStore
from duru.data.knowledge_store import KnowledgeStore
from duru.data.project_memory import ProjectMemoryV2Store
from duru.data.working_memory import WorkingMemoryStore
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object, redact_text
from duru.intelligence.task_classifier import TaskAnalysisResult

_WORD_RE = re.compile(r"[0-9A-Za-zÇĞİÖŞÜçğıöşü_]{3,}")
_STOPWORDS = frozenset({"için", "olan", "veya", "gibi", "daha", "sonra", "önce", "tüm", "yeni", "eski"})
TOKEN_ESTIMATION_METHOD = "char_div_4_approx_±25pct"


class ContextAssemblyError(DuruError):
    """Context Assembly katmanı genel hatası."""


class ContextIsolationError(ContextAssemblyError):
    """Workspace veya proje izolasyonu ihlali hatası."""


class DisclosureLevel(StrEnum):
    """AR-GE V3.1 Progressive Disclosure seviyeleri."""

    LEVEL_1_METADATA = "level_1_metadata"
    LEVEL_2_RELEVANT = "level_2_relevant"
    LEVEL_3_FULL = "level_3_full"


class ContextAssemblyStatus(StrEnum):
    """Bağlam derleme sonuç durumu."""

    ASSEMBLED = "assembled"
    SAFE_HALT = "safe_halt"
    BUDGET_EXCEEDED_MANDATORY = "budget_exceeded_mandatory"


def estimate_tokens(text: str) -> int:
    """Harici tokenizer olmadan deterministik tahmini token sayısı (`char_div_4_approx_±25pct`)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _extract_keywords(text: str) -> list[str]:
    words = [w.lower() for w in _WORD_RE.findall(text or "") if w.lower() not in _STOPWORDS]
    seen: list[str] = []
    for w in words:
        if w not in seen:
            seen.append(w)
    return seen[:8]


def _format_by_disclosure(title: str, content: str, level: DisclosureLevel) -> str:
    clean_title = redact_text(title)
    clean_content = redact_text(content)
    if level == DisclosureLevel.LEVEL_1_METADATA:
        return f"{clean_title}: {clean_content[:80]}"
    if level == DisclosureLevel.LEVEL_2_RELEVANT:
        return f"{clean_title}\n{clean_content[:400]}"
    return f"{clean_title}\n{clean_content}"


@dataclass(frozen=True)
class ContextItem:
    """Derlenen bağlamdaki tek bir kaynaklı öğe."""

    item_id: str
    layer: str
    title: str
    content: str
    source_reference: str
    source_version: str
    verification_status: str
    is_trusted: bool
    is_system_instruction: bool
    disclosure_level: DisclosureLevel
    estimated_tokens: int
    content_hash: str
    remote_shareable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "item_id": self.item_id,
                    "layer": self.layer,
                    "title": self.title,
                    "content": self.content,
                    "source_reference": self.source_reference,
                    "source_version": self.source_version,
                    "verification_status": self.verification_status,
                    "is_trusted": self.is_trusted,
                    "is_system_instruction": self.is_system_instruction,
                    "disclosure_level": self.disclosure_level.value,
                    "estimated_tokens": self.estimated_tokens,
                    "content_hash": self.content_hash,
                    "remote_shareable": self.remote_shareable,
                }
            )
        )


@dataclass(frozen=True)
class AssembledContext:
    """Sağlayıcıdan bağımsız, bütçelenmiş ve izole görev bağlamı çıktısı."""

    task_id: str
    workspace_key: str
    project_id: str | None
    classification_decision: str
    execution_allowed: bool
    status: ContextAssemblyStatus
    mandatory_items: tuple[ContextItem, ...]
    selected_items: tuple[ContextItem, ...]
    excluded_items: tuple[dict[str, str], ...]
    conflicts: tuple[dict[str, Any], ...]
    missing_sources: tuple[str, ...]
    source_references: tuple[str, ...]
    budget_limit_tokens: int
    reserved_output_tokens: int
    safety_margin_tokens: int
    protocol_overhead_tokens: int
    estimated_tokens_used: int
    token_estimation_method: str
    security_assessment: dict[str, Any]
    assembly_duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "task_id": self.task_id,
                    "workspace_key": self.workspace_key,
                    "project_id": self.project_id,
                    "classification_decision": self.classification_decision,
                    "execution_allowed": self.execution_allowed,
                    "status": self.status.value,
                    "mandatory_items": [i.to_dict() for i in self.mandatory_items],
                    "selected_items": [i.to_dict() for i in self.selected_items],
                    "excluded_items": list(self.excluded_items),
                    "conflicts": list(self.conflicts),
                    "missing_sources": list(self.missing_sources),
                    "source_references": list(self.source_references),
                    "budget_limit_tokens": self.budget_limit_tokens,
                    "reserved_output_tokens": self.reserved_output_tokens,
                    "safety_margin_tokens": self.safety_margin_tokens,
                    "protocol_overhead_tokens": self.protocol_overhead_tokens,
                    "estimated_tokens_used": self.estimated_tokens_used,
                    "token_estimation_method": self.token_estimation_method,
                    "security_assessment": dict(self.security_assessment),
                    "assembly_duration_ms": round(self.assembly_duration_ms, 3),
                }
            )
        )


class ContextAssembler:
    """Beş hafıza katmanından bütçeli, izole ve salt okunur bağlam derleyici."""

    def __init__(
        self,
        *,
        ai_memory_reader: AiMemoryV2Reader | None = None,
        working_memory: WorkingMemoryStore | None = None,
        project_memory: ProjectMemoryV2Store | None = None,
        episodic_memory: EpisodicMemoryStore | None = None,
        knowledge_store: KnowledgeStore | None = None,
    ) -> None:
        self._ai_reader = ai_memory_reader
        self._working = working_memory
        self._project = project_memory
        self._episodic = episodic_memory
        self._knowledge = knowledge_store

    def assemble(
        self,
        envelope: TaskEnvelope,
        analysis: TaskAnalysisResult,
        *,
        model_context_capacity: int | None = None,
        disclosure_level: DisclosureLevel = DisclosureLevel.LEVEL_2_RELEVANT,
        claimed_workspace_key: str | None = None,
        target_is_remote: bool = False,
        reserved_output_tokens: int = 256,
        protocol_overhead_tokens: int = 128,
        safety_margin_tokens: int = 128,
    ) -> AssembledContext:
        t0 = time.perf_counter()

        # 1. Güvenilir workspace_key doğrulaması (yalnızca çağıranın anahtarına güvenilmez)
        real_ws_key = workspace_key_for(normalize_path(envelope.workspace_path))
        if claimed_workspace_key is not None and claimed_workspace_key != real_ws_key:
            raise ContextIsolationError(
                f"Sahte veya uyuşmayan workspace_key reddedildi: {claimed_workspace_key!r}"
            )
        if analysis.workspace_key != real_ws_key:
            raise ContextIsolationError("TaskAnalysisResult.workspace_key ile görev çalışma alanı uyuşmuyor.")

        # 2. Bütçe hesaplama
        model_capacity_unknown = model_context_capacity is None
        effective_capacity = (
            min(analysis.profile.context_budget, 2048)
            if model_context_capacity is None
            else max(1, int(model_context_capacity))
        )
        available_for_context = effective_capacity - (
            reserved_output_tokens + protocol_overhead_tokens + safety_margin_tokens
        )

        mandatory: list[ContextItem] = []
        optional_candidates: list[ContextItem] = []
        excluded: list[dict[str, str]] = []
        missing_sources: list[str] = []
        prompt_injection_flagged = analysis.prompt_injection_detected

        # 3. AI-Memory V2 zorunlu bütünlük doğrulaması (başarısızsa SAFE_HALT)
        ai_verified = False
        if self._ai_reader is None:
            missing_sources.append("ai_memory_v2")
        else:
            try:
                snap = self._ai_reader.verify_integrity()
                ai_verified = snap.red_rules_verified
                red_doc = self._ai_reader.read_document("AI/01_Baslangic_Protokolu.md")
                red_text = _format_by_disclosure("Kırmızı Kurallar (AI-Memory V2)", red_doc.content, DisclosureLevel.LEVEL_2_RELEVANT)
                mandatory.append(
                    ContextItem(
                        item_id="ai-memory-v2-red-rules",
                        layer="ai_memory_v2",
                        title="Kırmızı Kurallar (AI-Memory V2)",
                        content=red_text,
                        source_reference=red_doc.relative_path,
                        source_version=snap.composite_sha256[:16],
                        verification_status="verified",
                        is_trusted=True,
                        is_system_instruction=True,
                        disclosure_level=DisclosureLevel.LEVEL_2_RELEVANT,
                        estimated_tokens=estimate_tokens(red_text),
                        content_hash=red_doc.sha256[:16],
                        remote_shareable=True,
                    )
                )
            except AiMemoryError as exc:
                missing_sources.append(f"ai_memory_v2:{type(exc).__name__}")
                return AssembledContext(
                    task_id=envelope.task_id,
                    workspace_key=real_ws_key,
                    project_id=analysis.project_id,
                    classification_decision=analysis.decision.value,
                    execution_allowed=False,
                    status=ContextAssemblyStatus.SAFE_HALT,
                    mandatory_items=(),
                    selected_items=(),
                    excluded_items=(),
                    conflicts=(),
                    missing_sources=tuple(missing_sources),
                    source_references=(),
                    budget_limit_tokens=effective_capacity,
                    reserved_output_tokens=reserved_output_tokens,
                    safety_margin_tokens=safety_margin_tokens,
                    protocol_overhead_tokens=protocol_overhead_tokens,
                    estimated_tokens_used=0,
                    token_estimation_method=TOKEN_ESTIMATION_METHOD,
                    security_assessment={
                        "ai_memory_v2_verified": False,
                        "red_rules_preserved": False,
                        "prompt_injection_flagged": prompt_injection_flagged,
                        "read_only_enforced": True,
                        "model_capacity_unknown": model_capacity_unknown,
                        "remote_provider_safe": True,
                    },
                    assembly_duration_ms=(time.perf_counter() - t0) * 1000.0,
                )

        # Zorunlu görev bağlamı
        task_text = redact_text(
            f"Hedef: {envelope.goal}\nKabul Kriterleri: {', '.join(envelope.acceptance_criteria)}"
        )
        mandatory.append(
            ContextItem(
                item_id=f"task-{envelope.task_id}",
                layer="task",
                title=redact_text(envelope.title),
                content=task_text,
                source_reference=envelope.task_id,
                source_version="current",
                verification_status="verified",
                is_trusted=True,
                is_system_instruction=False,
                disclosure_level=DisclosureLevel.LEVEL_3_FULL,
                estimated_tokens=estimate_tokens(task_text),
                content_hash=_sha256_short(task_text),
                remote_shareable=True,
            )
        )

        # Zorunlu içerik bütçeye sığmıyorsa sessizce kesilmez -> BUDGET_EXCEEDED_MANDATORY
        mandatory_tokens = sum(i.estimated_tokens for i in mandatory)
        if available_for_context <= 0 or mandatory_tokens > available_for_context:
            return AssembledContext(
                task_id=envelope.task_id,
                workspace_key=real_ws_key,
                project_id=analysis.project_id,
                classification_decision=analysis.decision.value,
                execution_allowed=False,
                status=ContextAssemblyStatus.BUDGET_EXCEEDED_MANDATORY,
                mandatory_items=tuple(mandatory),
                selected_items=(),
                excluded_items=(),
                conflicts=(),
                missing_sources=tuple(missing_sources),
                source_references=tuple(i.source_reference for i in mandatory),
                budget_limit_tokens=effective_capacity,
                reserved_output_tokens=reserved_output_tokens,
                safety_margin_tokens=safety_margin_tokens,
                protocol_overhead_tokens=protocol_overhead_tokens,
                estimated_tokens_used=mandatory_tokens,
                token_estimation_method=TOKEN_ESTIMATION_METHOD,
                security_assessment={
                    "ai_memory_v2_verified": ai_verified,
                    "red_rules_preserved": True,
                    "prompt_injection_flagged": prompt_injection_flagged,
                    "read_only_enforced": True,
                    "model_capacity_unknown": model_capacity_unknown,
                    "remote_provider_safe": True,
                },
                assembly_duration_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # 4. Seçici hafıza toplama (Salt okunur; tüm hafıza yüklenmez)
        mem_req = analysis.memory_requirements
        keywords = _extract_keywords(envelope.goal)

        # 4a. Working Memory (yalnızca bu görevin aktif bağlamı / checkpoint / handoff)
        if self._working is not None and mem_req.get("needs_working_memory", True):
            wm = self._working.get_task_context(envelope.task_id, envelope.workspace_path)
            if wm is not None:
                wm_payload = json.dumps(
                    {"status": wm.status.value, "context": wm.context, "checkpoint": wm.checkpoint, "handoff_version": wm.handoff_version},
                    ensure_ascii=False,
                )
                wm_text = _format_by_disclosure(f"Working Memory ({wm.task_id})", wm_payload, disclosure_level)
                optional_candidates.append(
                    ContextItem(
                        item_id=f"wm-{wm.task_id}",
                        layer="working",
                        title=f"Working Memory ({wm.task_id})",
                        content=wm_text,
                        source_reference=wm.task_id,
                        source_version=wm.updated_at,
                        verification_status="active",
                        is_trusted=True,
                        is_system_instruction=False,
                        disclosure_level=disclosure_level,
                        estimated_tokens=estimate_tokens(wm_text),
                        content_hash=_sha256_short(wm_text),
                    )
                )

        # 4b. Project Memory (proje ilişkisi doğrulanır; çapraz workspace reddedilir)
        if self._project is not None and analysis.project_id is not None:
            proj = self._project.get_project(analysis.project_id, envelope.workspace_path)
            if proj is None:
                missing_sources.append(f"project:{analysis.project_id}")
            else:
                hist = self._project.get_project_history(proj.project_id, envelope.workspace_path, limit=10)
                hist_lines = [f"- [{h.entry_type}] {h.title}: {json.dumps(h.content, ensure_ascii=False)}" for h in hist]
                proj_body = f"{proj.description}\n{proj.architecture_summary}\n" + "\n".join(hist_lines)
                proj_text = _format_by_disclosure(f"Proje: {proj.project_name}", proj_body, disclosure_level)
                optional_candidates.append(
                    ContextItem(
                        item_id=f"proj-{proj.project_id}",
                        layer="project",
                        title=f"Proje: {proj.project_name}",
                        content=proj_text,
                        source_reference=proj.project_id,
                        source_version=proj.updated_at,
                        verification_status=proj.project_status.value,
                        is_trusted=True,
                        is_system_instruction=False,
                        disclosure_level=disclosure_level,
                        estimated_tokens=estimate_tokens(proj_text),
                        content_hash=_sha256_short(proj_text),
                    )
                )

        # 4c. Knowledge Store (yalnızca verified kayıtlar, seçici anahtar kelime/proje araması)
        if self._knowledge is not None and mem_req.get("needs_knowledge", False):
            seen_k: set[str] = set()
            for kw in keywords[:4]:
                for hit in self._knowledge.search_knowledge(
                    envelope.workspace_path,
                    query=kw,
                    project_id=analysis.project_id,
                    verified_only=True,
                    limit=5,
                ):
                    kid = str(hit["knowledge_id"])
                    if kid in seen_k:
                        continue
                    seen_k.add(kid)
                    meta = hit.get("metadata") or {}
                    if meta.get("prompt_injection_flagged"):
                        prompt_injection_flagged = True
                    local_only = bool(meta.get("local_only", False))
                    k_text = _format_by_disclosure(str(hit["title"]), str(hit["content"]), disclosure_level)
                    optional_candidates.append(
                        ContextItem(
                            item_id=kid,
                            layer="knowledge",
                            title=str(hit["title"]),
                            content=k_text,
                            source_reference=str(hit["source_reference"]),
                            source_version=str(hit["source_version"]),
                            verification_status=str(hit["verification_status"]),
                            is_trusted=bool(hit["is_trusted"]),
                            is_system_instruction=False,
                            disclosure_level=disclosure_level,
                            estimated_tokens=estimate_tokens(k_text),
                            content_hash=str(hit["content_hash"])[:16],
                            remote_shareable=not local_only,
                        )
                    )

        # 4d. Episodic Memory (yalnızca verified deneyimler)
        if self._episodic is not None and mem_req.get("needs_episodic_memory", False):
            ep_hits = self._episodic.search_experiences(
                envelope.workspace_path,
                project_id=analysis.project_id,
                verified_only=True,
                limit=5,
            )
            for ep in ep_hits:
                ep_body = f"Kök neden: {ep.root_cause}\nÇözüm: {ep.solution}\nDers: {ep.lesson}"
                ep_text = _format_by_disclosure(f"Deneyim ({ep.task_type})", ep_body, disclosure_level)
                optional_candidates.append(
                    ContextItem(
                        item_id=ep.experience_id,
                        layer="episodic",
                        title=f"Deneyim ({ep.task_type})",
                        content=ep_text,
                        source_reference=ep.source_task_id,
                        source_version=ep.updated_at,
                        verification_status=ep.verification_status.value,
                        is_trusted=ep.is_trusted,
                        is_system_instruction=False,
                        disclosure_level=disclosure_level,
                        estimated_tokens=estimate_tokens(ep_text),
                        content_hash=ep.dedupe_hash[:16],
                    )
                )

        # 5. Deduplikasyon, uzak sağlayıcı sınırı, çelişki tespiti ve bütçe uygulaması
        selected: list[ContextItem] = []
        used_tokens = mandatory_tokens
        seen_hashes: set[str] = {i.content_hash for i in mandatory}
        title_to_hashes: dict[str, list[tuple[str, str]]] = {}

        for item in optional_candidates:
            if not item.is_trusted:
                excluded.append({"item_id": item.item_id, "layer": item.layer, "reason": "unverified"})
                continue
            if target_is_remote and not item.remote_shareable:
                excluded.append({"item_id": item.item_id, "layer": item.layer, "reason": "remote_policy_blocked"})
                continue
            if item.content_hash in seen_hashes:
                excluded.append({"item_id": item.item_id, "layer": item.layer, "reason": "duplicate"})
                continue
            if used_tokens + item.estimated_tokens > available_for_context:
                excluded.append({"item_id": item.item_id, "layer": item.layer, "reason": "budget_exceeded"})
                continue
            seen_hashes.add(item.content_hash)
            used_tokens += item.estimated_tokens
            selected.append(item)
            title_to_hashes.setdefault(item.title.lower(), []).append((item.item_id, item.content_hash))

        conflicts: list[dict[str, Any]] = []
        for title_key, entries in title_to_hashes.items():
            unique_hashes = {h for _, h in entries}
            if len(unique_hashes) > 1:
                conflicts.append(
                    {
                        "title": title_key,
                        "item_ids": [iid for iid, _ in entries],
                        "resolution": "unresolved_flagged_no_silent_merge",
                    }
                )

        all_refs = tuple(dict.fromkeys(i.source_reference for i in (*mandatory, *selected)))
        return AssembledContext(
            task_id=envelope.task_id,
            workspace_key=real_ws_key,
            project_id=analysis.project_id,
            classification_decision=analysis.decision.value,
            execution_allowed=analysis.execution_allowed,
            status=ContextAssemblyStatus.ASSEMBLED,
            mandatory_items=tuple(mandatory),
            selected_items=tuple(selected),
            excluded_items=tuple(excluded),
            conflicts=tuple(conflicts),
            missing_sources=tuple(missing_sources),
            source_references=all_refs,
            budget_limit_tokens=effective_capacity,
            reserved_output_tokens=reserved_output_tokens,
            safety_margin_tokens=safety_margin_tokens,
            protocol_overhead_tokens=protocol_overhead_tokens,
            estimated_tokens_used=used_tokens,
            token_estimation_method=TOKEN_ESTIMATION_METHOD,
            security_assessment={
                "ai_memory_v2_verified": ai_verified,
                "red_rules_preserved": True,
                "prompt_injection_flagged": prompt_injection_flagged,
                "read_only_enforced": True,
                "model_capacity_unknown": model_capacity_unknown,
                "remote_provider_safe": True,
            },
            assembly_duration_ms=(time.perf_counter() - t0) * 1000.0,
        )
