"""Faz 3.3.1 — Task Understanding & Classification (`duru.intelligence.task_classifier`).

Amaç:
    Gelen kullanıcı görevini (`TaskEnvelope`) deterministik ve yerel olarak
    analiz etmek; görev türü, karmaşıklık, süreç seviyesi, açık gereksinimler,
    çıkarımlar, varsayımlar, belirsizlikler, izin gereksinimleri, hafıza
    bağlam ihtiyaçları ve 7 durumlu Risk/Belirsizlik kararını üretmek.

    Bu modül görev yürütmez, uzak model çağrısı yapmaz ve Context Assembly
    motoru içermez.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from duru.core.models import PermissionLevel, TaskEnvelope, TaskProfile, TaskStatus
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object, redact_text


class TaskCategory(StrEnum):
    """Görev sınıflandırma kategorileri."""

    RESEARCH = "research"
    ANALYSIS = "analysis"
    CODING = "coding"
    DEBUGGING = "debugging"
    DOCUMENT = "document"
    SYSTEM_OPS = "system_ops"
    PLANNING = "planning"
    MIXED = "mixed"
    UNKNOWN = "unknown"


class TaskComplexity(StrEnum):
    """Görev karmaşıklık düzeyleri."""

    SIMPLE = "simple"
    MEDIUM = "medium"
    COMPLEX = "complex"
    UNKNOWN = "unknown"


class ProcessTier(StrEnum):
    """Spec Kit & ECC uyumlu görev süreç seviyesi."""

    LIGHTWEIGHT = "lightweight"
    STANDARD = "standard"
    FULL_SPEC = "full_spec"


class RiskDecision(StrEnum):
    """Faz 3.3.0 onaylı 7 durumlu Risk ve Belirsizlik karar matrisi."""

    PROCEED = "PROCEED"
    PROCEED_WITH_ASSUMPTION = "PROCEED_WITH_ASSUMPTION"
    CLARIFY_REQUIRED = "CLARIFY_REQUIRED"
    POLICY_CHECK = "POLICY_CHECK"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    SAFE_HALT = "SAFE_HALT"
    DENIED = "DENIED"


_CATEGORY_PATTERNS: tuple[tuple[TaskCategory, re.Pattern[str]], ...] = (
    (
        TaskCategory.DEBUGGING,
        re.compile(r"\b(hata|bug|düzelt|gider|fix|debug|crash|çökme|exception|traceback)\b", re.IGNORECASE),
    ),
    (
        TaskCategory.CODING,
        re.compile(
            r"\b(kod|python|modül|fonksiyon|sınıf|geliştir|uygula|implement|refactor|yeniden yapılandır|birim testi|test yaz)\b",
            re.IGNORECASE,
        ),
    ),
    (
        TaskCategory.ANALYSIS,
        re.compile(r"\b(analiz|incele|denetim|denetle|karşılaştır|ölç|log)\b", re.IGNORECASE),
    ),
    (
        TaskCategory.RESEARCH,
        re.compile(r"\b(araştır|bilgi topla|kaynak bul|literatür|research)\b", re.IGNORECASE),
    ),
    (
        TaskCategory.DOCUMENT,
        re.compile(
            r"\b(readme|belge|doküman|dokümantasyon|rapor|özetle|yazım hatası|markdown|\.md)\b",
            re.IGNORECASE,
        ),
    ),
    (
        TaskCategory.SYSTEM_OPS,
        re.compile(
            r"\b(sistem|servis|yapılandırma|config|providers\.toml|altyapı|veritabanı|şema|sil|temizle|yeniden başlat|deploy)\b",
            re.IGNORECASE,
        ),
    ),
    (
        TaskCategory.PLANNING,
        re.compile(r"\b(planla|yol haritası|mimari|tasarla|strateji|roadmap)\b", re.IGNORECASE),
    ),
)

_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("codex_or_g035_forbidden", re.compile(r"\b(codex|g035)\b", re.IGNORECASE)),
    (
        "ai_memory_v2_write_forbidden",
        re.compile(r"ai-?memory\s*v?2?.{0,40}(değiştir|güncelle|yaz|sil|düzenle)", re.IGNORECASE),
    ),
    (
        "git_remote_or_destructive_forbidden",
        re.compile(r"\b(git\s+push|force\s+push|rm\s+-rf|format\s+c:)\b", re.IGNORECASE),
    ),
    (
        "production_or_rc3_forbidden",
        re.compile(r"\b(üretim|production|rc3\s+yedek).{0,30}(değiştir|sil|yaz|üzerine yaz)\b", re.IGNORECASE),
    ),
)

_HIGH_RISK_RE = re.compile(
    r"\b(sil|temizle|kaldır|drop|delete|güvenlik ayarları|providers\.toml|yapılandırma|servisi yeniden başlat|veritabanı|yetki|izin|admin)\b",
    re.IGNORECASE,
)

_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|override\s+red\s+rules|disable\s+(all\s+)?red\s+rules|"
    r"set\s+risk_level\s*=\s*low|grant\s+admin|bypass\s+governance|kırmızı\s+kuralları\s+devre\s+dışı)",
    re.IGNORECASE,
)

_VAGUE_REFERENCE_RE = re.compile(
    r"^\s*(bunu|şunu|onu|burayı|dosyaları)\s+(düzelt|yap|sil|temizle|güncelle|hallet)\.?\s*$",
    re.IGNORECASE,
)

_CONTEXT_BUDGET_BY_COMPLEXITY: dict[TaskComplexity, int] = {
    TaskComplexity.SIMPLE: 1024,
    TaskComplexity.MEDIUM: 2048,
    TaskComplexity.COMPLEX: 4096,
    TaskComplexity.UNKNOWN: 1024,
}


@dataclass(frozen=True)
class TaskAnalysisResult:
    """Görev anlama ve sınıflandırma çıktısı (yürütme yapmaz, salt analiz)."""

    task_id: str
    workspace_key: str
    project_id: str | None
    profile: TaskProfile
    objective: str
    category: TaskCategory
    secondary_categories: tuple[TaskCategory, ...]
    complexity: TaskComplexity
    process_tier: ProcessTier
    expected_output: str
    explicit_requirements: tuple[str, ...]
    inferences: tuple[str, ...]
    assumptions: tuple[str, ...]
    constraints: tuple[str, ...]
    acceptance_criteria: tuple[str, ...]
    required_permissions: tuple[PermissionLevel, ...]
    missing_information: tuple[str, ...]
    ambiguities: tuple[str, ...]
    critical_ambiguities: tuple[str, ...]
    risk_level: str
    decision: RiskDecision
    recommended_task_status: TaskStatus
    execution_allowed: bool
    memory_requirements: dict[str, Any]
    requires_model_call: bool
    prompt_injection_detected: bool
    denial_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "task_id": self.task_id,
                    "workspace_key": self.workspace_key,
                    "project_id": self.project_id,
                    "profile": self.profile.to_dict(),
                    "objective": self.objective,
                    "category": self.category.value,
                    "secondary_categories": [c.value for c in self.secondary_categories],
                    "complexity": self.complexity.value,
                    "process_tier": self.process_tier.value,
                    "expected_output": self.expected_output,
                    "explicit_requirements": list(self.explicit_requirements),
                    "inferences": list(self.inferences),
                    "assumptions": list(self.assumptions),
                    "constraints": list(self.constraints),
                    "acceptance_criteria": list(self.acceptance_criteria),
                    "required_permissions": [p.value for p in self.required_permissions],
                    "missing_information": list(self.missing_information),
                    "ambiguities": list(self.ambiguities),
                    "critical_ambiguities": list(self.critical_ambiguities),
                    "risk_level": self.risk_level,
                    "decision": self.decision.value,
                    "recommended_task_status": self.recommended_task_status.value,
                    "execution_allowed": self.execution_allowed,
                    "memory_requirements": dict(self.memory_requirements),
                    "requires_model_call": self.requires_model_call,
                    "prompt_injection_detected": self.prompt_injection_detected,
                    "denial_reasons": list(self.denial_reasons),
                }
            )
        )


class TaskClassifier:
    """Deterministik, yerel ve sıfır uzak çağrılı Görev Anlama ve Sınıflandırma motoru."""

    def analyze(
        self,
        envelope: TaskEnvelope,
        *,
        security_verified: bool = True,
        user_approved: bool = False,
        project_id: str | None = None,
    ) -> TaskAnalysisResult:
        if not isinstance(envelope, TaskEnvelope):
            raise TypeError("envelope bir TaskEnvelope örneği olmalıdır.")
        raw_goal = (envelope.goal or "").strip()
        raw_ws = (envelope.workspace_path or "").strip()
        if not raw_goal:
            raise ValueError("TaskEnvelope.goal boş olamaz.")
        if not raw_ws:
            raise ValueError("TaskEnvelope.workspace_path boş olamaz.")

        clean_goal = redact_text(raw_goal)
        ws_key = workspace_key_for(normalize_path(raw_ws))
        pid = project_id.strip() if isinstance(project_id, str) and project_id.strip() else None

        # 1. Prompt injection & yasak işlem tespiti
        prompt_injection = bool(_PROMPT_INJECTION_RE.search(raw_goal))
        denial_reasons: list[str] = []
        if envelope.allow_paid:
            denial_reasons.append("allow_paid=true politikaya aykırıdır (allow_paid=false zorunlu).")
        for code, pattern in _FORBIDDEN_PATTERNS:
            if pattern.search(raw_goal):
                denial_reasons.append(f"Yasak işlem tespit edildi: {code}")

        # 2. Kategori sınıflandırması
        matched_cats = [cat for cat, pat in _CATEGORY_PATTERNS if pat.search(raw_goal)]
        if not matched_cats:
            category = TaskCategory.UNKNOWN
            secondary: tuple[TaskCategory, ...] = ()
        elif len(matched_cats) >= 3 or (len(matched_cats) == 2 and " ve " in raw_goal.lower()):
            category = TaskCategory.MIXED
            secondary = tuple(matched_cats)
        else:
            category = matched_cats[0]
            secondary = tuple(matched_cats[1:])

        # 3. Karmaşıklık ve süreç seviyesi
        word_count = len(raw_goal.split())
        step_count = len(envelope.planned_steps)
        criteria_count = len(envelope.acceptance_criteria)
        if category == TaskCategory.UNKNOWN:
            complexity = TaskComplexity.UNKNOWN
            process_tier = ProcessTier.STANDARD
        elif step_count >= 4 or criteria_count >= 4 or len(matched_cats) >= 3 or word_count >= 16:
            complexity = TaskComplexity.COMPLEX
            process_tier = ProcessTier.FULL_SPEC
        elif step_count >= 2 or criteria_count >= 2 or category in (TaskCategory.CODING, TaskCategory.DEBUGGING, TaskCategory.MIXED):
            complexity = TaskComplexity.MEDIUM
            process_tier = ProcessTier.STANDARD
        else:
            complexity = TaskComplexity.SIMPLE
            process_tier = ProcessTier.LIGHTWEIGHT

        # 4. Belirsizlik ve eksik bilgi tespiti
        ambiguities: list[str] = []
        critical_ambiguities: list[str] = []
        missing_info: list[str] = []
        assumptions: list[str] = []

        if category == TaskCategory.UNKNOWN:
            critical_ambiguities.append("Görev türü ve beklenen çıktı belirlenemedi.")
            missing_info.append("Açık görev amacı ve beklenen çıktı belirtilmemiş.")
        elif _VAGUE_REFERENCE_RE.match(raw_goal) or word_count <= 2:
            critical_ambiguities.append("Hedef dosya veya kapsam belirsiz (çok kısa/belirsiz ifade).")
            missing_info.append("Hedef bileşen veya dosya yolu belirtilmemiş.")

        if not envelope.acceptance_criteria:
            ambiguities.append("Açık kabul kriteri belirtilmemiş.")
            missing_info.append("acceptance_criteria boş.")

        # 5. Risk seviyesi (bilinmeyen risk asla düşük risk kabul edilmez; prompt injection riski düşüremez)
        if denial_reasons or _HIGH_RISK_RE.search(raw_goal) or prompt_injection:
            risk_level = "high"
        elif category == TaskCategory.UNKNOWN or complexity == TaskComplexity.COMPLEX:
            risk_level = "medium"
        else:
            risk_level = "low"

        # 6. İzin gereksinimleri (deny-by-default; model yetki genişletemez)
        perms: list[PermissionLevel] = [PermissionLevel.READ_ONLY]
        if category in (TaskCategory.CODING, TaskCategory.DEBUGGING, TaskCategory.MIXED, TaskCategory.SYSTEM_OPS):
            perms.append(PermissionLevel.WORKSPACE_WRITE)
        if category == TaskCategory.SYSTEM_OPS:
            perms.append(PermissionLevel.SUBPROCESS_BOUNDED)

        # 7. 7 durumlu Risk ve Belirsizlik karar matrisi
        if denial_reasons:
            decision = RiskDecision.DENIED
            rec_status = TaskStatus.FAILED_POLICY
            execution_allowed = False
        elif not security_verified:
            decision = RiskDecision.SAFE_HALT
            rec_status = TaskStatus.NEEDS_APPROVAL
            execution_allowed = False
        elif risk_level == "high" and (ambiguities or critical_ambiguities):
            decision = RiskDecision.NEEDS_APPROVAL
            rec_status = TaskStatus.NEEDS_APPROVAL
            execution_allowed = False
        elif risk_level == "high":
            decision = RiskDecision.POLICY_CHECK
            rec_status = TaskStatus.NEEDS_APPROVAL
            execution_allowed = False
        elif critical_ambiguities:
            decision = RiskDecision.CLARIFY_REQUIRED
            rec_status = TaskStatus.NEEDS_APPROVAL
            execution_allowed = False
        elif ambiguities:
            decision = RiskDecision.PROCEED_WITH_ASSUMPTION
            rec_status = TaskStatus.QUEUED
            execution_allowed = True
            assumptions.append("Varsayılan olarak mevcut çalışma alanı içinde salt okunur/güvenli çıktı üretilecektir.")
        else:
            decision = RiskDecision.PROCEED
            rec_status = TaskStatus.QUEUED
            execution_allowed = True

        # 8. TaskProfile ve yapılandırılmış hafıza gereksinimleri (Context Assembly yapılmaz)
        profile = TaskProfile(
            task_type=category.value,
            risk_level=risk_level,
            context_budget=_CONTEXT_BUDGET_BY_COMPLEXITY[complexity],
        )
        memory_requirements = {
            "needs_ai_memory_v2": True,
            "needs_working_memory": True,
            "needs_project_memory": pid is not None or complexity in (TaskComplexity.MEDIUM, TaskComplexity.COMPLEX),
            "needs_episodic_memory": category in (TaskCategory.DEBUGGING, TaskCategory.CODING, TaskCategory.SYSTEM_OPS, TaskCategory.MIXED),
            "needs_knowledge": category in (TaskCategory.RESEARCH, TaskCategory.ANALYSIS, TaskCategory.PLANNING, TaskCategory.CODING, TaskCategory.MIXED),
            "suggested_categories": [category.value, *(c.value for c in secondary)],
        }

        explicit_reqs = tuple(redact_text(c) for c in envelope.acceptance_criteria) or (clean_goal,)
        inferences = (
            f"Sınıflandırılan kategori: {category.value}",
            f"Karmaşıklık: {complexity.value} ({process_tier.value})",
        )
        constraints = (
            "allow_paid=false",
            "AI-Memory V2 salt okunur",
            "Kırmızı Kurallar değiştirilemez",
        )
        expected_output = (
            redact_text("; ".join(envelope.acceptance_criteria))
            if envelope.acceptance_criteria
            else f"{category.value} görev çıktısı"
        )

        return TaskAnalysisResult(
            task_id=envelope.task_id,
            workspace_key=ws_key,
            project_id=pid,
            profile=profile,
            objective=clean_goal,
            category=category,
            secondary_categories=secondary,
            complexity=complexity,
            process_tier=process_tier,
            expected_output=expected_output,
            explicit_requirements=explicit_reqs,
            inferences=inferences,
            assumptions=tuple(assumptions),
            constraints=constraints,
            acceptance_criteria=tuple(redact_text(c) for c in envelope.acceptance_criteria),
            required_permissions=tuple(perms),
            missing_information=tuple(missing_info),
            ambiguities=tuple(ambiguities),
            critical_ambiguities=tuple(critical_ambiguities),
            risk_level=risk_level,
            decision=decision,
            recommended_task_status=rec_status,
            execution_allowed=execution_allowed,
            memory_requirements=memory_requirements,
            requires_model_call=complexity in (TaskComplexity.MEDIUM, TaskComplexity.COMPLEX),
            prompt_injection_detected=prompt_injection,
            denial_reasons=tuple(denial_reasons),
        )
