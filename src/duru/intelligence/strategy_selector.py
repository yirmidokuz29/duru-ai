"""Faz 3.3.3 — Execution Planning & Strategy (`duru.intelligence.strategy_selector`).

Amaç:
    `TaskAnalysisResult` ve `AssembledContext` üzerinden güvenli, adaptif
    (Spec Kit + ECC + Ponytail uyumlu), bağımlılık doğrulamalı ve izlenebilir
    yürütme planları (`ExecutionPlan`) üretmek.

    Bu modül görev yürütmez, uzak sağlayıcı çağrısı yapmaz, ayrı AttemptBudget
    veya yeni SQLite tablosu oluşturmaz.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import MAX_TASK_ATTEMPTS_CAP, PermissionLevel, TaskEnvelope
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object, redact_text
from duru.intelligence.context_assembler import AssembledContext, ContextAssemblyStatus
from duru.intelligence.task_classifier import ProcessTier, RiskDecision, TaskAnalysisResult

ACTIVE_PROVIDER_CHAIN: tuple[str, ...] = ("antigravity_g082", "nvidia_nim", "ollama_local")
PROVIDER_ATTEMPT_LIMITS: dict[str, int] = {
    "antigravity_g082": 2,
    "nvidia_nim": 3,
    "ollama_local": 2,
}
MAX_HANDOFFS = 3


class ExecutionPlanningError(DuruError):
    """Execution Planning katmanı genel hatası."""


class PlanDependencyError(ExecutionPlanningError):
    """Geçersiz, yinelenen veya döngüsel plan adımı bağımlılığı hatası."""


class PlanIntegrityError(ExecutionPlanningError):
    """Plan kimlik, workspace, proje veya bütünlük uyuşmazlığı hatası."""


@dataclass(frozen=True)
class PlanStep:
    """Tek bir doğrulanabilir plan adımı."""

    step_id: str
    title: str
    description: str
    depends_on: tuple[str, ...]
    required_permissions: tuple[PermissionLevel, ...]
    context_layers_needed: tuple[str, ...]
    verification_method: str
    checkpoint_required: bool
    reversible: bool
    rollback_note: str
    executable_now: bool

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "step_id": self.step_id,
                    "title": self.title,
                    "description": self.description,
                    "depends_on": list(self.depends_on),
                    "required_permissions": [p.value for p in self.required_permissions],
                    "context_layers_needed": list(self.context_layers_needed),
                    "verification_method": self.verification_method,
                    "checkpoint_required": self.checkpoint_required,
                    "reversible": self.reversible,
                    "rollback_note": self.rollback_note,
                    "executable_now": self.executable_now,
                }
            )
        )


def validate_plan_steps(steps: tuple[PlanStep, ...]) -> tuple[str, ...]:
    """Adım kimliklerini, bağımlılık referanslarını, döngüleri ve ön koşul yürütme kuralını doğrular."""
    if not steps:
        raise PlanDependencyError("Yürütme planı en az bir adım içermelidir.")
    step_map: dict[str, PlanStep] = {}
    for step in steps:
        sid = step.step_id.strip()
        if not sid:
            raise PlanDependencyError("PlanStep.step_id boş olamaz.")
        if sid in step_map:
            raise PlanDependencyError(f"Yinelenen step_id: {sid!r}")
        step_map[sid] = step

    for step in steps:
        if step.depends_on and step.executable_now:
            raise PlanDependencyError(
                f"Ön koşulu tamamlanmamış adım ({step.step_id}) executable_now=True olamaz."
            )
        for dep in step.depends_on:
            if dep not in step_map:
                raise PlanDependencyError(
                    f"Geçersiz bağımlılık referansı: {step.step_id} -> {dep!r}"
                )

    # DFS ile döngüsel bağımlılık kontrolü
    state: dict[str, int] = {sid: 0 for sid in step_map}  # 0=unvisited, 1=visiting, 2=done

    def dfs(sid: str) -> None:
        state[sid] = 1
        for dep in step_map[sid].depends_on:
            if state[dep] == 1:
                raise PlanDependencyError(f"Döngüsel plan bağımlılığı tespit edildi: {sid} -> {dep}")
            if state[dep] == 0:
                dfs(dep)
        state[sid] = 2

    for sid in step_map:
        if state[sid] == 0:
            dfs(sid)

    return tuple(s.step_id for s in steps if not s.depends_on)


@dataclass(frozen=True)
class ExecutionPlan:
    """Değişmez, bütünlük özetli ve güvenli yürütme planı (yürütme izni değildir)."""

    plan_id: str
    plan_hash: str
    task_id: str
    workspace_key: str
    project_id: str | None
    objective: str
    expected_output: str
    process_tier: ProcessTier
    explicit_requirements: tuple[str, ...]
    constraints: tuple[str, ...]
    acceptance_criteria: tuple[str, ...]
    steps: tuple[PlanStep, ...]
    independent_step_ids: tuple[str, ...]
    required_permissions: tuple[PermissionLevel, ...]
    provider_chain: tuple[str, ...]
    attempt_budget_limits: dict[str, Any]
    allow_paid: bool
    risk_level: str
    decision: RiskDecision
    execution_allowed: bool
    requires_pre_execution_policy_recheck: bool
    requires_revalidation_on_change: bool
    context_budget_tokens: int
    estimated_tokens_planned: int
    provider_switch_recheck_required: bool
    safe_halt_conditions: tuple[str, ...]
    rollback_strategy: str
    checkpoint_strategy: dict[str, Any]
    risks_and_ambiguities: tuple[str, ...]
    planning_duration_ms: float
    remote_model_calls: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "plan_id": self.plan_id,
                    "plan_hash": self.plan_hash,
                    "task_id": self.task_id,
                    "workspace_key": self.workspace_key,
                    "project_id": self.project_id,
                    "objective": self.objective,
                    "expected_output": self.expected_output,
                    "process_tier": self.process_tier.value,
                    "explicit_requirements": list(self.explicit_requirements),
                    "constraints": list(self.constraints),
                    "acceptance_criteria": list(self.acceptance_criteria),
                    "steps": [s.to_dict() for s in self.steps],
                    "independent_step_ids": list(self.independent_step_ids),
                    "required_permissions": [p.value for p in self.required_permissions],
                    "provider_chain": list(self.provider_chain),
                    "attempt_budget_limits": dict(self.attempt_budget_limits),
                    "allow_paid": self.allow_paid,
                    "risk_level": self.risk_level,
                    "decision": self.decision.value,
                    "execution_allowed": self.execution_allowed,
                    "requires_pre_execution_policy_recheck": self.requires_pre_execution_policy_recheck,
                    "requires_revalidation_on_change": self.requires_revalidation_on_change,
                    "context_budget_tokens": self.context_budget_tokens,
                    "estimated_tokens_planned": self.estimated_tokens_planned,
                    "provider_switch_recheck_required": self.provider_switch_recheck_required,
                    "safe_halt_conditions": list(self.safe_halt_conditions),
                    "rollback_strategy": self.rollback_strategy,
                    "checkpoint_strategy": dict(self.checkpoint_strategy),
                    "risks_and_ambiguities": list(self.risks_and_ambiguities),
                    "planning_duration_ms": round(self.planning_duration_ms, 3),
                    "remote_model_calls": self.remote_model_calls,
                }
            )
        )


def _compute_plan_hash(
    task_id: str,
    workspace_key: str,
    decision: RiskDecision,
    steps: tuple[PlanStep, ...],
) -> str:
    canonical = json.dumps(
        {
            "task_id": task_id,
            "workspace_key": workspace_key,
            "decision": decision.value,
            "steps": [(s.step_id, s.title, s.depends_on) for s in steps],
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ExecutionStrategySelector:
    """Adaptif, güvenli ve deterministik yürütme planı oluşturucu."""

    def verify_plan_integrity(self, plan: ExecutionPlan) -> bool:
        expected = _compute_plan_hash(plan.task_id, plan.workspace_key, plan.decision, plan.steps)
        return plan.plan_hash == expected

    def build_plan(
        self,
        envelope: TaskEnvelope,
        analysis: TaskAnalysisResult,
        context: AssembledContext,
    ) -> ExecutionPlan:
        t0 = time.perf_counter()

        # 1. Kimlik, workspace ve proje tutarlılığı doğrulaması
        real_ws_key = workspace_key_for(normalize_path(envelope.workspace_path))
        if (
            envelope.task_id != analysis.task_id
            or envelope.task_id != context.task_id
            or analysis.workspace_key != real_ws_key
            or context.workspace_key != real_ws_key
            or analysis.project_id != context.project_id
        ):
            raise PlanIntegrityError(
                "Görev, workspace veya proje kimlikleri (envelope / analysis / context) uyuşmuyor."
            )

        # 2. Risk kararını asla gevşetme; bağlam hatası varsa SAFE_HALT'a yükselt
        decision = analysis.decision
        execution_allowed = analysis.execution_allowed and context.execution_allowed
        if context.status != ContextAssemblyStatus.ASSEMBLED:
            decision = RiskDecision.SAFE_HALT
            execution_allowed = False

        # 3. Adaptif adım üretimi (ProcessTier)
        perms = analysis.required_permissions
        tier = analysis.process_tier
        if tier == ProcessTier.LIGHTWEIGHT:
            raw_steps = (
                PlanStep(
                    step_id="step-1",
                    title="Hızlı İnceleme ve Çıktı",
                    description=redact_text(f"Minimum kapsamda hedefi gerçekleştir: {analysis.objective}"),
                    depends_on=(),
                    required_permissions=perms,
                    context_layers_needed=("ai_memory_v2", "task"),
                    verification_method="Temel çıktı ve kabul kriteri kontrolü",
                    checkpoint_required=False,
                    reversible=True,
                    rollback_note="Salt okunur veya tek dosya geri alma",
                    executable_now=execution_allowed,
                ),
            )
        elif tier == ProcessTier.STANDARD:
            raw_steps = (
                PlanStep(
                    step_id="step-1",
                    title="Mevcut Kod ve Bağlam İncelemesi",
                    description="İlgili dosyaları ve mevcut testleri incele.",
                    depends_on=(),
                    required_permissions=(PermissionLevel.READ_ONLY,),
                    context_layers_needed=("ai_memory_v2", "task", "working", "project"),
                    verification_method="Etki alanı doğrulaması",
                    checkpoint_required=False,
                    reversible=True,
                    rollback_note="Salt okunur adım",
                    executable_now=execution_allowed,
                ),
                PlanStep(
                    step_id="step-2",
                    title="Kontrollü Uygulama (Ponytail)",
                    description="Yalnızca gerekli dosyalarda küçük ve kontrollü değişiklik yap.",
                    depends_on=("step-1",),
                    required_permissions=perms,
                    context_layers_needed=("ai_memory_v2", "task", "working", "knowledge", "episodic"),
                    verification_method="Hedefli birim testi",
                    checkpoint_required=True,
                    reversible=True,
                    rollback_note="Çalışma alanı checkpoint geri yükleme",
                    executable_now=False,
                ),
                PlanStep(
                    step_id="step-3",
                    title="Doğrulama ve Regresyon",
                    description="Kabul kriterlerini ve mevcut regresyon testlerini doğrula.",
                    depends_on=("step-2",),
                    required_permissions=(PermissionLevel.READ_ONLY,),
                    context_layers_needed=("task", "working"),
                    verification_method="VerificationRunner + birim testleri",
                    checkpoint_required=False,
                    reversible=True,
                    rollback_note="Salt okunur doğrulama",
                    executable_now=False,
                ),
            )
        else:  # FULL_SPEC (Karmaşık görev)
            raw_steps = (
                PlanStep(
                    step_id="step-1",
                    title="Şartname ve Etki Analizi (Spec Kit)",
                    description="Gereksinimleri, alternatifleri, riskleri ve sınırları netleştir.",
                    depends_on=(),
                    required_permissions=(PermissionLevel.READ_ONLY,),
                    context_layers_needed=("ai_memory_v2", "task", "project", "knowledge"),
                    verification_method="Kabul kriteri ve kapsam kontrolü",
                    checkpoint_required=True,
                    reversible=True,
                    rollback_note="Salt okunur analiz",
                    executable_now=execution_allowed,
                ),
                PlanStep(
                    step_id="step-2",
                    title="Önce Test (TDD)",
                    description="Kabul kriterlerini doğrulayan testleri yaz.",
                    depends_on=("step-1",),
                    required_permissions=perms,
                    context_layers_needed=("task", "working", "project"),
                    verification_method="TDD kırmızı faz doğrulaması",
                    checkpoint_required=True,
                    reversible=True,
                    rollback_note="Test dosyası geri alma",
                    executable_now=False,
                ),
                PlanStep(
                    step_id="step-3",
                    title="Aşamalı Uygulama",
                    description="Minimum gerekli kapsamda aşamalı değişiklik yap.",
                    depends_on=("step-2",),
                    required_permissions=perms,
                    context_layers_needed=("ai_memory_v2", "task", "working", "episodic", "knowledge"),
                    verification_method="Birim testleri + mimari sınır kontrolü",
                    checkpoint_required=True,
                    reversible=False if analysis.risk_level == "high" else True,
                    rollback_note="Checkpoint üzerinden önceki duruma dönüş; geri alınamaz işlemde onay zorunlu",
                    executable_now=False,
                ),
                PlanStep(
                    step_id="step-4",
                    title="Bütünleşik Kabul ve Regresyon",
                    description="Tam regresyon, güvenlik ve kabul kriteri doğrulaması yap.",
                    depends_on=("step-3",),
                    required_permissions=(PermissionLevel.READ_ONLY,),
                    context_layers_needed=("ai_memory_v2", "task", "working"),
                    verification_method="Tam regresyon + VerificationRunner",
                    checkpoint_required=True,
                    reversible=True,
                    rollback_note="Salt okunur doğrulama",
                    executable_now=False,
                ),
            )

        independent_ids = validate_plan_steps(raw_steps)
        plan_hash = _compute_plan_hash(envelope.task_id, real_ws_key, decision, raw_steps)

        attempt_budget_limits = {
            "max_total_attempts": MAX_TASK_ATTEMPTS_CAP,
            "max_handoffs": MAX_HANDOFFS,
            "per_provider": dict(PROVIDER_ATTEMPT_LIMITS),
            "forbidden_providers": ["codex", "g035"],
        }
        checkpoint_strategy = {
            "checkpoint_required_steps": [s.step_id for s in raw_steps if s.checkpoint_required],
            "prevent_completed_step_rerun": True,
            "handoff_minimum_context": ["task_id", "completed_steps", "remaining_steps", "file_checksums"],
            "irreversible_requires_approval": True,
        }
        safe_halt_conditions = (
            "AI-Memory V2 SHA-256 doğrulaması başarısız olursa dur",
            "Zorunlu bağlam bütçeye sığmazsa dur",
            "AttemptBudget (7 deneme / 3 handoff) tükenirse dur",
            "Yürütme öncesi Security Policy yeniden doğrulaması başarısız olursa dur",
        )
        risks_and_amb = tuple(
            [*analysis.critical_ambiguities, *analysis.ambiguities, *analysis.denial_reasons]
        )

        return ExecutionPlan(
            plan_id=f"plan-{envelope.task_id}-{plan_hash[:8]}",
            plan_hash=plan_hash,
            task_id=envelope.task_id,
            workspace_key=real_ws_key,
            project_id=analysis.project_id,
            objective=analysis.objective,
            expected_output=analysis.expected_output,
            process_tier=tier,
            explicit_requirements=analysis.explicit_requirements,
            constraints=analysis.constraints,
            acceptance_criteria=analysis.acceptance_criteria,
            steps=raw_steps,
            independent_step_ids=independent_ids,
            required_permissions=perms,
            provider_chain=ACTIVE_PROVIDER_CHAIN,
            attempt_budget_limits=attempt_budget_limits,
            allow_paid=False,
            risk_level=analysis.risk_level,
            decision=decision,
            execution_allowed=execution_allowed,
            requires_pre_execution_policy_recheck=True,
            requires_revalidation_on_change=True,
            context_budget_tokens=context.budget_limit_tokens,
            estimated_tokens_planned=context.estimated_tokens_used,
            provider_switch_recheck_required=True,
            safe_halt_conditions=safe_halt_conditions,
            rollback_strategy="Checkpoint tabanlı geri dönüş; geri alınamaz işlemlerde mevcut onay politikası uygulanır.",
            checkpoint_strategy=checkpoint_strategy,
            risks_and_ambiguities=risks_and_amb,
            planning_duration_ms=(time.perf_counter() - t0) * 1000.0,
            remote_model_calls=0,
        )
