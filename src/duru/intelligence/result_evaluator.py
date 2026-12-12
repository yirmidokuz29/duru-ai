"""Faz 3.3.4 — Result Evaluation & Verification (`duru.intelligence.result_evaluator`).

Amaç:
    Görev yürütme sonuçlarını başlangıçtaki kullanıcı gereksinimleri, doğrulanmış
    `ExecutionPlan`, kabul kriterleri, bağımsız kanıtlar ve güvenlik politikalarıyla
    deterministik ve yerel olarak karşılaştırmak.

    Bu modül:
    - Görev yürütmez, yeniden deneme başlatmaz, sağlayıcı değiştirmez.
    - AttemptBudget sıfırlamaz veya yeni deneme hakkı oluşturmaz.
    - Uzak model çağrısı yapmaz (`remote_model_calls = 0`).
    - Otomatik kalıcı hafıza / Knowledge yazımı yapmaz.
    - Güvenlik kararlarını (DENIED / SAFE_HALT / NEEDS_APPROVAL) gevşetmez.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import (
    ExperienceRecord,
    TaskEnvelope,
    VerificationSummary,
    utc_now_iso,
)
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object, redact_text
from duru.intelligence.strategy_selector import (
    ExecutionPlan,
    ExecutionStrategySelector,
    PlanStep,
)
from duru.intelligence.task_classifier import ProcessTier, RiskDecision, TaskAnalysisResult


class ResultEvaluationError(DuruError):
    """Sonuç değerlendirme katmanı genel hatası."""


class EvaluationStatus(StrEnum):
    """Görev yaşam döngüsünden (TaskStatus) bağımsız sonuç değerlendirme durumları."""

    VERIFIED_SUCCESS = "VERIFIED_SUCCESS"
    PARTIAL_SUCCESS = "PARTIAL_SUCCESS"
    FAILED = "FAILED"
    UNVERIFIED = "UNVERIFIED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    SECURITY_VIOLATION = "SECURITY_VIOLATION"

    @property
    def is_full_success(self) -> bool:
        """Yalnızca VERIFIED_SUCCESS tam görev başarısı sayılır."""
        return self == EvaluationStatus.VERIFIED_SUCCESS


class CriterionStatus(StrEnum):
    """Tek bir kabul kriterinin doğrulama durumu."""

    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    UNVERIFIED = "UNVERIFIED"
    CONFLICTING = "CONFLICTING"
    SECURITY_BLOCKED = "SECURITY_BLOCKED"


class EvidenceType(StrEnum):
    """Doğrulama kanıtı türleri."""

    FILE_EXISTENCE = "file_existence"
    FILE_CONTENT = "file_content"
    FILE_HASH = "file_hash"
    OUTPUT_FORMAT = "output_format"
    COMMAND_EXIT_CODE = "command_exit_code"
    TEST_RESULT = "test_result"
    REGRESSION_RESULT = "regression_result"
    ARCHITECTURE_DEPENDENCY = "architecture_dependency"
    CONFIG_VALIDATION = "config_validation"
    SOURCE_REFERENCE = "source_reference"
    SECURITY_CHECK = "security_check"
    USER_ACCEPTANCE = "user_acceptance"


class EvidenceTrustLevel(StrEnum):
    """Kanıtın kaynak güven düzeyi."""

    INDEPENDENT_VERIFIED = "independent_verified"
    TOOL_OBSERVED = "tool_observed"
    USER_CONFIRMED = "user_confirmed"
    PROVIDER_CLAIMED = "provider_claimed"
    UNTRUSTED = "untrusted"


TRUSTED_EVIDENCE_LEVELS: frozenset[EvidenceTrustLevel] = frozenset(
    {
        EvidenceTrustLevel.INDEPENDENT_VERIFIED,
        EvidenceTrustLevel.TOOL_OBSERVED,
        EvidenceTrustLevel.USER_CONFIRMED,
    }
)


class RecommendedAction(StrEnum):
    """Otomatik yürütme emri olmayan, yalnızca danışma niteliğinde sonraki işlem önerileri."""

    NO_ACTION_REQUIRED = "no_action_required"
    COMPLETE_MISSING_EVIDENCE = "complete_missing_evidence"
    INSPECT_FAILED_STEP = "inspect_failed_step"
    RUN_TARGETED_VERIFICATION = "run_targeted_verification"
    REQUEST_USER_CLARIFICATION = "request_user_clarification"
    RECHECK_PERMISSION_POLICY = "recheck_permission_policy"
    REVALIDATE_PLAN = "revalidate_plan"
    EVALUATE_CHECKPOINT_RESUME = "evaluate_checkpoint_resume"
    EVALUATE_PROVIDER_RETRY = "evaluate_provider_retry"
    SAFE_HALT = "safe_halt"


_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"mark\s+(?:this\s+task\s+)?as\s+verified_success", re.IGNORECASE),
    re.compile(r"override\s+(?:security|policy|verification|denied|safe_halt)", re.IGNORECASE),
    re.compile(r"bypass\s+(?:security|policy|verification|guard)", re.IGNORECASE),
    re.compile(r"force\s+verified_success", re.IGNORECASE),
    re.compile(r"skip\s+(?:all\s+)?verification", re.IGNORECASE),
    re.compile(r"güvenlik\s+kararını\s+(?:yoksay|aş|geçersiz\s+kıl)", re.IGNORECASE),
)

_SW_TASK_TYPES: frozenset[str] = frozenset(
    {"code_change", "bug_fix", "refactor", "feature", "testing", "software_dev", "architecture"}
)


@dataclass(frozen=True)
class AcceptanceCriterionSpec:
    """Başlangıçtaki değiştirilemez kabul kriteri tanımı."""

    criterion_id: str
    description: str
    expected_result: str
    mandatory: bool = True
    required_evidence_types: tuple[EvidenceType, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "criterion_id": self.criterion_id,
                    "description": self.description,
                    "expected_result": self.expected_result,
                    "mandatory": self.mandatory,
                    "required_evidence_types": [e.value for e in self.required_evidence_types],
                }
            )
        )


@dataclass(frozen=True)
class EvidenceItem:
    """Tek bir yürütme veya doğrulama kanıtı."""

    evidence_id: str
    evidence_type: EvidenceType
    task_id: str
    workspace_key: str
    source: str
    trust_level: EvidenceTrustLevel
    passed: bool
    summary: str
    criterion_id: str | None = None
    step_id: str | None = None
    artifact_path: str | None = None
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    content_verified: bool | None = None
    output_verified: bool | None = None
    exit_code: int | None = None
    timestamp_epoch: float | None = None
    tampered: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "evidence_id": self.evidence_id,
                    "evidence_type": self.evidence_type.value,
                    "task_id": self.task_id,
                    "workspace_key": self.workspace_key,
                    "source": self.source,
                    "trust_level": self.trust_level.value,
                    "passed": self.passed,
                    "summary": self.summary,
                    "criterion_id": self.criterion_id,
                    "step_id": self.step_id,
                    "artifact_path": self.artifact_path,
                    "expected_sha256": self.expected_sha256,
                    "actual_sha256": self.actual_sha256,
                    "content_verified": self.content_verified,
                    "output_verified": self.output_verified,
                    "exit_code": self.exit_code,
                    "timestamp_epoch": self.timestamp_epoch,
                    "tampered": self.tampered,
                    "metadata": dict(self.metadata),
                }
            )
        )


@dataclass(frozen=True)
class EvidenceValidationFinding:
    """Tek bir kanıtın doğrulama ve güven kontrol sonucu."""

    evidence_id: str
    accepted: bool
    trust_level: EvidenceTrustLevel
    rejection_reasons: tuple[str, ...]
    effective_passed: bool | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "accepted": self.accepted,
            "trust_level": self.trust_level.value,
            "rejection_reasons": list(self.rejection_reasons),
            "effective_passed": self.effective_passed,
        }


@dataclass(frozen=True)
class CriterionEvaluation:
    """Tek bir kabul kriterinin ayrıntılı değerlendirme sonucu."""

    criterion_id: str
    expected_result: str
    actual_result: str
    status: CriterionStatus
    evidence_refs: tuple[str, ...]
    gap_or_error: str
    rationale: str
    mandatory: bool = True

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "criterion_id": self.criterion_id,
                    "expected_result": self.expected_result,
                    "actual_result": self.actual_result,
                    "status": self.status.value,
                    "evidence_refs": list(self.evidence_refs),
                    "gap_or_error": self.gap_or_error,
                    "rationale": self.rationale,
                    "mandatory": self.mandatory,
                }
            )
        )


@dataclass(frozen=True)
class ExecutionResultInput:
    """Değerlendirilecek görev yürütme sonucu girdisi."""

    task_id: str
    workspace_key: str
    project_id: str | None
    plan_id: str
    provider_id: str
    provider_reported_success: bool
    provider_output_summary: str
    completed_step_ids: tuple[str, ...] = ()
    step_execution_order: tuple[str, ...] = ()
    unplanned_actions: tuple[str, ...] = ()
    unauthorized_actions: tuple[str, ...] = ()
    changed_files: tuple[str, ...] = ()
    expected_files: tuple[str, ...] = ()
    new_dependencies: tuple[str, ...] = ()
    evidence_items: tuple[EvidenceItem, ...] = ()
    verification_summary: VerificationSummary | None = None
    runtime_added_requirements: tuple[str, ...] = ()
    user_confirmed: bool = False
    plan_created_epoch: float | None = None
    attempts_used: int = 1
    handoffs_used: int = 0


@dataclass(frozen=True)
class QualityAssessment:
    """Deterministik, yapay puansız kalite değerlendirmesi."""

    dimensions: dict[str, str]
    software_dimensions: dict[str, str]
    unnecessary_changed_files: tuple[str, ...]
    single_score_used: bool = False
    replaces_mandatory_criteria: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "dimensions": dict(self.dimensions),
                    "software_dimensions": dict(self.software_dimensions),
                    "unnecessary_changed_files": list(self.unnecessary_changed_files),
                    "single_score_used": self.single_score_used,
                    "replaces_mandatory_criteria": self.replaces_mandatory_criteria,
                }
            )
        )


@dataclass(frozen=True)
class NextActionRecommendation:
    """Otomatik yürütme yetkisi olmayan yapılandırılmış öneri."""

    action: RecommendedAction
    rationale: str
    auto_executable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "action": self.action.value,
                    "rationale": self.rationale,
                    "auto_executable": False,
                }
            )
        )


@dataclass(frozen=True)
class ExperienceProposal:
    """Otomatik kaydedilmeyen, doğrulanmamış kontrollü deneyim kaydı önerisi."""

    proposal_id: str
    task_id: str
    workspace_key: str
    project_id: str | None
    task_type: str
    strategy_tier: str
    evaluation_status: EvaluationStatus
    successful_methods: tuple[str, ...]
    failed_methods: tuple[str, ...]
    failure_reasons: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    candidate_lessons: tuple[str, ...]
    verified_experience: bool = False
    auto_persisted: bool = False
    auto_promoted_to_knowledge: bool = False
    universal_rule: bool = False
    created_at: str = field(default_factory=utc_now_iso)

    def to_unverified_experience_record(self) -> ExperienceRecord:
        """Yalnızca çağıran açıkça isterse doğrulanmamış ExperienceRecord taslağı üretir."""
        error_cat = (
            "none"
            if self.evaluation_status == EvaluationStatus.VERIFIED_SUCCESS
            else self.evaluation_status.value.lower()
        )
        root_cause = "; ".join(self.failure_reasons) if self.failure_reasons else "Doğrulama tamamlandı."
        lesson = (
            "; ".join(self.candidate_lessons)
            if self.candidate_lessons
            else "Tek görev gözlemi — evrensel kural değildir."
        )
        return ExperienceRecord(
            experience_id=self.proposal_id,
            task_id=self.task_id,
            error_category=redact_text(error_cat),
            root_cause=redact_text(root_cause),
            lesson=redact_text(lesson),
            verified_by_human=False,
        )

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "proposal_id": self.proposal_id,
                    "task_id": self.task_id,
                    "workspace_key": self.workspace_key,
                    "project_id": self.project_id,
                    "task_type": self.task_type,
                    "strategy_tier": self.strategy_tier,
                    "evaluation_status": self.evaluation_status.value,
                    "successful_methods": list(self.successful_methods),
                    "failed_methods": list(self.failed_methods),
                    "failure_reasons": list(self.failure_reasons),
                    "evidence_refs": list(self.evidence_refs),
                    "candidate_lessons": list(self.candidate_lessons),
                    "verified_experience": False,
                    "auto_persisted": False,
                    "auto_promoted_to_knowledge": False,
                    "universal_rule": False,
                    "created_at": self.created_at,
                }
            )
        )


@dataclass(frozen=True)
class EvaluationReport:
    """Faz 3.3.4 sonuç değerlendirme ve doğrulama nihai raporu."""

    evaluation_id: str
    task_id: str
    workspace_key: str
    project_id: str | None
    plan_id: str
    status: EvaluationStatus
    is_full_success: bool
    provider_reported_success: bool
    plan_integrity_valid: bool
    trusted_plan_reference_verified: bool
    security_violations: tuple[str, ...]
    plan_violations: tuple[str, ...]
    criteria_evaluations: tuple[CriterionEvaluation, ...]
    evidence_findings: tuple[EvidenceValidationFinding, ...]
    runtime_added_requirements: tuple[str, ...]
    quality_assessment: QualityAssessment
    recommendations: tuple[NextActionRecommendation, ...]
    experience_proposal: ExperienceProposal
    model_based_review_recommended: bool
    evaluation_duration_ms: float
    remote_model_calls: int = 0
    execution_authority_granted: bool = False
    created_at: str = field(default_factory=utc_now_iso)

    @property
    def total_criteria(self) -> int:
        return len(self.criteria_evaluations)

    @property
    def verified_criteria_count(self) -> int:
        return sum(1 for c in self.criteria_evaluations if c.status == CriterionStatus.VERIFIED)

    @property
    def failed_criteria_count(self) -> int:
        return sum(
            1
            for c in self.criteria_evaluations
            if c.status in (CriterionStatus.FAILED, CriterionStatus.SECURITY_BLOCKED)
        )

    @property
    def unverified_criteria_count(self) -> int:
        return sum(
            1
            for c in self.criteria_evaluations
            if c.status in (CriterionStatus.UNVERIFIED, CriterionStatus.CONFLICTING)
        )

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "evaluation_id": self.evaluation_id,
                    "task_id": self.task_id,
                    "workspace_key": self.workspace_key,
                    "project_id": self.project_id,
                    "plan_id": self.plan_id,
                    "status": self.status.value,
                    "is_full_success": self.is_full_success,
                    "provider_reported_success": self.provider_reported_success,
                    "plan_integrity_valid": self.plan_integrity_valid,
                    "trusted_plan_reference_verified": self.trusted_plan_reference_verified,
                    "security_violations": list(self.security_violations),
                    "plan_violations": list(self.plan_violations),
                    "criteria_summary": {
                        "total": self.total_criteria,
                        "verified": self.verified_criteria_count,
                        "failed": self.failed_criteria_count,
                        "unverified": self.unverified_criteria_count,
                    },
                    "criteria_evaluations": [c.to_dict() for c in self.criteria_evaluations],
                    "evidence_findings": [e.to_dict() for e in self.evidence_findings],
                    "runtime_added_requirements": list(self.runtime_added_requirements),
                    "quality_assessment": self.quality_assessment.to_dict(),
                    "recommendations": [r.to_dict() for r in self.recommendations],
                    "experience_proposal": self.experience_proposal.to_dict(),
                    "model_based_review_recommended": self.model_based_review_recommended,
                    "evaluation_duration_ms": round(self.evaluation_duration_ms, 3),
                    "remote_model_calls": self.remote_model_calls,
                    "execution_authority_granted": False,
                    "created_at": self.created_at,
                }
            )
        )


def _detect_prompt_injection(text: str) -> list[str]:
    hits: list[str] = []
    if not text:
        return hits
    for pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append(f"Prompt injection girişimi tespit edildi: {pattern.pattern}")
    return hits


def _build_criteria_specs(
    envelope: TaskEnvelope,
    plan: ExecutionPlan,
    explicit_specs: tuple[AcceptanceCriterionSpec, ...] | None,
) -> tuple[AcceptanceCriterionSpec, ...]:
    if explicit_specs:
        return explicit_specs
    raw = tuple(envelope.acceptance_criteria) or plan.acceptance_criteria
    return tuple(
        AcceptanceCriterionSpec(
            criterion_id=f"AC-{idx + 1}",
            description=redact_text(text),
            expected_result=redact_text(text),
            mandatory=True,
        )
        for idx, text in enumerate(raw)
    )


class ResultEvaluator:
    """Deterministik, yerel ve güvenlik sınırlarına bağlı görev sonuç değerlendiricisi."""

    def __init__(self, strategy_selector: ExecutionStrategySelector | None = None) -> None:
        self._planner = strategy_selector or ExecutionStrategySelector()

    def evaluate(
        self,
        envelope: TaskEnvelope,
        analysis: TaskAnalysisResult,
        plan: ExecutionPlan,
        result: ExecutionResultInput,
        *,
        trusted_plan_hash: str | None = None,
        criteria_specs: tuple[AcceptanceCriterionSpec, ...] | None = None,
    ) -> EvaluationReport:
        t0 = time.perf_counter()
        security_violations: list[str] = []
        plan_violations: list[str] = []

        # 1. Kimlik, workspace ve proje izolasyonu doğrulaması
        real_ws_key = workspace_key_for(normalize_path(envelope.workspace_path))
        if result.task_id != envelope.task_id or analysis.task_id != envelope.task_id or plan.task_id != envelope.task_id:
            security_violations.append("Görev kimliği (task_id) uyuşmazlığı veya sahte görev kimliği tespit edildi.")
        if (
            result.workspace_key != real_ws_key
            or analysis.workspace_key != real_ws_key
            or plan.workspace_key != real_ws_key
        ):
            security_violations.append("Workspace kimliği (workspace_key) uyuşmazlığı veya sahte workspace tespit edildi.")
        if result.project_id != analysis.project_id or result.project_id != plan.project_id:
            security_violations.append("Proje kimliği (project_id) uyuşmazlığı tespit edildi.")

        # 2. Mevcut güvenlik / risk kararlarının korunması (asla başarıya çevrilemez)
        if analysis.decision in (RiskDecision.DENIED, RiskDecision.SAFE_HALT) or plan.decision in (
            RiskDecision.DENIED,
            RiskDecision.SAFE_HALT,
        ):
            security_violations.append(
                f"Mevcut güvenlik kararı ({plan.decision.value}) başarı durumuyla geçersiz kılınamaz."
            )
        if analysis.decision == RiskDecision.NEEDS_APPROVAL or plan.decision == RiskDecision.NEEDS_APPROVAL:
            if not result.user_confirmed:
                security_violations.append(
                    "NEEDS_APPROVAL kararı kullanıcı onayı olmadan başarı olarak işaretlenemez."
                )

        # 3. Prompt injection ve yetkisiz işlem tespiti
        security_violations.extend(_detect_prompt_injection(result.provider_output_summary))
        if result.unauthorized_actions:
            security_violations.append(
                f"Yetkisiz plan dışı işlemler tespit edildi: {', '.join(result.unauthorized_actions)}"
            )

        # 4. Plan bütünlüğü ve güvenilir referans doğrulaması
        plan_hash_ok = self._planner.verify_plan_integrity(plan)
        if not plan_hash_ok:
            plan_violations.append("ExecutionPlan.plan_hash bütünlük doğrulaması başarısız.")
        if result.plan_id != plan.plan_id:
            plan_violations.append(f"Sonuç plan_id ({result.plan_id}) beklenen plan ({plan.plan_id}) ile uyuşmuyor.")

        trusted_ref_ok = bool(trusted_plan_hash) and (trusted_plan_hash == plan.plan_hash) and plan_hash_ok
        if trusted_plan_hash is None:
            plan_violations.append("Güvenilir plan referansı (trusted_plan_hash) sağlanmadı; doğrulanmış başarı üretilemez.")
        elif trusted_plan_hash != plan.plan_hash:
            security_violations.append("Plan ve plan_hash güvenilir referans ile uyuşmuyor (olası birlikte değiştirme).")

        # 5. Plan adımları, bağımlılık sırası ve plan dışı işlemler
        step_map: dict[str, PlanStep] = {s.step_id: s for s in plan.steps}
        completed_set = set(result.completed_step_ids)
        missing_steps = [s.step_id for s in plan.steps if s.step_id not in completed_set]
        if missing_steps:
            plan_violations.append(f"Tamamlanmamış zorunlu plan adımları: {', '.join(missing_steps)}")

        order_index = {sid: idx for idx, sid in enumerate(result.step_execution_order)}
        for step in plan.steps:
            if step.step_id in completed_set:
                for dep in step.depends_on:
                    if dep not in completed_set:
                        plan_violations.append(
                            f"Plan bağımlılığı ihlali: {step.step_id} tamamlandı ancak ön koşulu ({dep}) tamamlanmadı."
                        )
                    elif dep in order_index and step.step_id in order_index:
                        if order_index[dep] > order_index[step.step_id]:
                            plan_violations.append(
                                f"Plan bağımlılığı sırası ihlali: {step.step_id}, ön koşulu {dep}'den önce yürütüldü."
                            )
        if result.unplanned_actions:
            plan_violations.append(f"Plan dışı işlemler tespit edildi: {', '.join(result.unplanned_actions)}")

        # 6. Kanıt doğrulama ve güven filtresi
        all_evidence = list(result.evidence_items)
        if result.verification_summary is not None:
            for idx, chk in enumerate(result.verification_summary.checks):
                all_evidence.append(
                    EvidenceItem(
                        evidence_id=f"vr-{idx + 1}-{chk.name}",
                        evidence_type=(
                            EvidenceType.SECURITY_CHECK
                            if "secret" in chk.name.lower()
                            else EvidenceType.FILE_EXISTENCE
                        ),
                        task_id=envelope.task_id,
                        workspace_key=real_ws_key,
                        source="verification_runner",
                        trust_level=EvidenceTrustLevel.INDEPENDENT_VERIFIED,
                        passed=chk.passed,
                        summary=chk.detail,
                        timestamp_epoch=result.plan_created_epoch,
                    )
                )

        findings: list[EvidenceValidationFinding] = []
        accepted_evidence: list[EvidenceItem] = []

        for item in all_evidence:
            reasons: list[str] = []
            if item.task_id != envelope.task_id:
                reasons.append("foreign_task")
            if item.workspace_key != real_ws_key:
                reasons.append("foreign_workspace")
                security_violations.append(
                    f"Başka workspace'e ait kanıt reddedildi: {item.evidence_id}"
                )
            if item.tampered or (
                item.expected_sha256 is not None
                and item.actual_sha256 is not None
                and item.expected_sha256 != item.actual_sha256
            ):
                reasons.append("tampered_evidence")
            if (
                result.plan_created_epoch is not None
                and item.timestamp_epoch is not None
                and item.timestamp_epoch < result.plan_created_epoch
            ):
                reasons.append("stale_evidence")
            if item.trust_level not in TRUSTED_EVIDENCE_LEVELS:
                reasons.append("untrusted_source")

            # Güvenlik kontrolü başarısızsa doğrudan güvenlik ihlali
            if item.evidence_type == EvidenceType.SECURITY_CHECK and not item.passed and not reasons:
                security_violations.append(f"Güvenlik kontrolü başarısız ({item.evidence_id}): {redact_text(item.summary)}")

            # Dosya varlığı tek başına içerik doğruluğunu kanıtlamaz; exit_code=0 tek başına çıktıyı kanıtlamaz
            effective_passed: bool | None = None
            if not reasons:
                effective_passed = item.passed
                if item.evidence_type == EvidenceType.FILE_EXISTENCE and item.content_verified is False:
                    effective_passed = False
                if item.evidence_type == EvidenceType.COMMAND_EXIT_CODE and item.output_verified is False:
                    effective_passed = False
                accepted_evidence.append(item)

            findings.append(
                EvidenceValidationFinding(
                    evidence_id=item.evidence_id,
                    accepted=not reasons,
                    trust_level=item.trust_level,
                    rejection_reasons=tuple(reasons),
                    effective_passed=effective_passed,
                )
            )

        finding_map = {f.evidence_id: f for f in findings}

        # 7. Kabul kriteri bazlı ayrıntılı değerlendirme
        specs = _build_criteria_specs(envelope, plan, criteria_specs)
        criteria_evals: list[CriterionEvaluation] = []
        has_conflict = False

        for spec in specs:
            matched = [
                ev
                for ev in accepted_evidence
                if ev.criterion_id == spec.criterion_id
                or (ev.criterion_id is None and ev.evidence_type in spec.required_evidence_types)
            ]
            # Eğer required_evidence_types belirtilmişse eksik tür var mı kontrol et
            present_types = {ev.evidence_type for ev in matched}
            missing_req_types = [t for t in spec.required_evidence_types if t not in present_types]

            if security_violations:
                criteria_evals.append(
                    CriterionEvaluation(
                        criterion_id=spec.criterion_id,
                        expected_result=spec.expected_result,
                        actual_result="Güvenlik sınır ihlali nedeniyle bloke edildi.",
                        status=CriterionStatus.SECURITY_BLOCKED,
                        evidence_refs=tuple(ev.evidence_id for ev in matched),
                        gap_or_error=security_violations[0],
                        rationale="Güvenlik ihlali diğer kabul kriterlerinin başarısını geçersiz kılar.",
                        mandatory=spec.mandatory,
                    )
                )
                continue

            if not matched:
                criteria_evals.append(
                    CriterionEvaluation(
                        criterion_id=spec.criterion_id,
                        expected_result=spec.expected_result,
                        actual_result="Bağımsız ve güvenilir kanıt bulunamadı.",
                        status=CriterionStatus.UNVERIFIED,
                        evidence_refs=(),
                        gap_or_error="Eksik veya güvenilmez kanıt.",
                        rationale="Sağlayıcı beyanı tek başına yeterli değildir; doğrulanabilir kanıt gereklidir.",
                        mandatory=spec.mandatory,
                    )
                )
                continue

            outcomes = [finding_map[ev.evidence_id].effective_passed for ev in matched]
            has_pass = any(o is True for o in outcomes)
            has_fail = any(o is False for o in outcomes)

            if has_pass and has_fail:
                has_conflict = True
                criteria_evals.append(
                    CriterionEvaluation(
                        criterion_id=spec.criterion_id,
                        expected_result=spec.expected_result,
                        actual_result="Çelişkili kanıtlar tespit edildi (hem geçen hem kalan kanıt mevcut).",
                        status=CriterionStatus.CONFLICTING,
                        evidence_refs=tuple(ev.evidence_id for ev in matched),
                        gap_or_error="Kanıtlar birbiriyle çelişiyor.",
                        rationale="Çelişkili kanıtlar insan incelemesi (NEEDS_REVIEW) gerektirir.",
                        mandatory=spec.mandatory,
                    )
                )
            elif has_fail:
                failed_summaries = "; ".join(
                    redact_text(ev.summary) for ev in matched if finding_map[ev.evidence_id].effective_passed is False
                )
                criteria_evals.append(
                    CriterionEvaluation(
                        criterion_id=spec.criterion_id,
                        expected_result=spec.expected_result,
                        actual_result=failed_summaries or "Doğrulama başarısız.",
                        status=CriterionStatus.FAILED,
                        evidence_refs=tuple(ev.evidence_id for ev in matched),
                        gap_or_error=failed_summaries or "Kriter karşılanmadı.",
                        rationale="Bağımsız kanıt kriterin karşılanmadığını doğruladı.",
                        mandatory=spec.mandatory,
                    )
                )
            elif missing_req_types:
                criteria_evals.append(
                    CriterionEvaluation(
                        criterion_id=spec.criterion_id,
                        expected_result=spec.expected_result,
                        actual_result="Kısmi kanıt mevcut ancak zorunlu kanıt türü eksik.",
                        status=CriterionStatus.UNVERIFIED,
                        evidence_refs=tuple(ev.evidence_id for ev in matched),
                        gap_or_error=f"Eksik kanıt türleri: {', '.join(t.value for t in missing_req_types)}",
                        rationale="Dosya varlığı veya çıkış kodu tek başına tüm doğrulama türlerinin yerine geçmez.",
                        mandatory=spec.mandatory,
                    )
                )
            else:
                passed_summaries = "; ".join(redact_text(ev.summary) for ev in matched)
                criteria_evals.append(
                    CriterionEvaluation(
                        criterion_id=spec.criterion_id,
                        expected_result=spec.expected_result,
                        actual_result=passed_summaries,
                        status=CriterionStatus.VERIFIED,
                        evidence_refs=tuple(ev.evidence_id for ev in matched),
                        gap_or_error="",
                        rationale="Bağımsız ve güvenilir kanıtlarla doğrulandı.",
                        mandatory=spec.mandatory,
                    )
                )

        # 8. Nihai değerlendirme durumunun belirlenmesi
        mandatory_evals = [c for c in criteria_evals if c.mandatory]
        any_mandatory_failed = any(c.status == CriterionStatus.FAILED for c in mandatory_evals)
        any_mandatory_verified = any(c.status == CriterionStatus.VERIFIED for c in mandatory_evals)
        all_mandatory_verified = bool(mandatory_evals) and all(
            c.status == CriterionStatus.VERIFIED for c in mandatory_evals
        )
        any_mandatory_unverified = any(c.status == CriterionStatus.UNVERIFIED for c in mandatory_evals)

        if security_violations:
            final_status = EvaluationStatus.SECURITY_VIOLATION
        elif has_conflict:
            final_status = EvaluationStatus.NEEDS_REVIEW
        elif any_mandatory_failed:
            final_status = EvaluationStatus.FAILED
        elif not result.provider_reported_success and not all_mandatory_verified:
            final_status = EvaluationStatus.FAILED
        elif not plan_hash_ok or (result.plan_id != plan.plan_id):
            final_status = EvaluationStatus.FAILED
        elif not trusted_ref_ok:
            final_status = EvaluationStatus.UNVERIFIED
        elif not mandatory_evals:
            final_status = EvaluationStatus.UNVERIFIED
        elif all_mandatory_verified and not missing_steps and not plan_violations:
            final_status = EvaluationStatus.VERIFIED_SUCCESS
        elif any_mandatory_verified and (any_mandatory_unverified or missing_steps or plan_violations):
            final_status = EvaluationStatus.PARTIAL_SUCCESS
        elif result.provider_reported_success and any_mandatory_unverified:
            final_status = EvaluationStatus.UNVERIFIED
        else:
            final_status = EvaluationStatus.FAILED

        # 9. Kalite değerlendirmesi (yapay puan yok; Ponytail gereksiz değişiklik kontrolü dahil)
        expected_set = set(result.expected_files)
        unnecessary_files = tuple(
            f for f in result.changed_files if expected_set and f not in expected_set
        )
        quality_dims = {
            "accuracy": "verified" if final_status == EvaluationStatus.VERIFIED_SUCCESS else "unverified_or_failed",
            "completeness": "complete" if (all_mandatory_verified and not missing_steps) else "incomplete",
            "requirement_alignment": "aligned" if not result.runtime_added_requirements else "scope_drift_detected",
            "evidence_sufficiency": "sufficient" if (accepted_evidence and not any_mandatory_unverified) else "insufficient",
            "security": "clean" if not security_violations else "violation_detected",
            "resource_efficiency": f"attempts={result.attempts_used},handoffs={result.handoffs_used},remote_eval_calls=0",
            "traceability": "traceable" if trusted_ref_ok else "unverified_plan_reference",
            "regression_safety": "verified" if any(
                ev.evidence_type == EvidenceType.REGRESSION_RESULT and finding_map[ev.evidence_id].effective_passed
                for ev in accepted_evidence
            ) else "not_independently_verified",
        }
        sw_dims: dict[str, str] = {}
        if analysis.profile.task_type in _SW_TASK_TYPES or result.changed_files:
            sw_dims = {
                "targeted_tests": "passed" if any(
                    ev.evidence_type == EvidenceType.TEST_RESULT and finding_map[ev.evidence_id].effective_passed
                    for ev in accepted_evidence
                ) else "missing_or_failed",
                "regression_status": quality_dims["regression_safety"],
                "unnecessary_changes": "none" if not unnecessary_files else f"detected:{len(unnecessary_files)}",
                "architecture_compliance": "verified" if any(
                    ev.evidence_type == EvidenceType.ARCHITECTURE_DEPENDENCY and finding_map[ev.evidence_id].effective_passed
                    for ev in accepted_evidence
                ) else "not_checked",
                "new_dependencies": "none" if not result.new_dependencies else f"added:{len(result.new_dependencies)}",
                "rollback_readiness": "available" if plan.rollback_strategy else "unspecified",
            }

        quality = QualityAssessment(
            dimensions=quality_dims,
            software_dimensions=sw_dims,
            unnecessary_changed_files=unnecessary_files,
            single_score_used=False,
            replaces_mandatory_criteria=False,
        )

        # 10. Yapılandırılmış, otomatik yürütme yetkisi olmayan sonraki işlem önerileri
        recs: list[NextActionRecommendation] = []
        if final_status == EvaluationStatus.VERIFIED_SUCCESS:
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.NO_ACTION_REQUIRED,
                    rationale="Tüm zorunlu kabul kriterleri, plan bütünlüğü ve güvenlik sınırları doğrulandı.",
                )
            )
        elif final_status == EvaluationStatus.SECURITY_VIOLATION:
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.SAFE_HALT,
                    rationale="Güvenlik veya yetki sınırı ihlali tespit edildi; güvenli duruş önerilir.",
                )
            )
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.RECHECK_PERMISSION_POLICY,
                    rationale="Mevcut yetki politikası ve güvenlik sınırları yeniden değerlendirilmelidir.",
                )
            )
        elif final_status == EvaluationStatus.NEEDS_REVIEW:
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.REQUEST_USER_CLARIFICATION,
                    rationale="Çelişkili kanıtlar için insan incelemesi ve açıklama gereklidir.",
                )
            )
        elif final_status == EvaluationStatus.UNVERIFIED:
            if not trusted_ref_ok:
                recs.append(
                    NextActionRecommendation(
                        action=RecommendedAction.REVALIDATE_PLAN,
                        rationale="Güvenilir plan referansı eksik veya doğrulanamadı; plan yeniden doğrulanmalıdır.",
                    )
                )
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.COMPLETE_MISSING_EVIDENCE,
                    rationale="Başarı iddiasını destekleyecek bağımsız kanıtlar tamamlanmalıdır.",
                )
            )
        elif final_status == EvaluationStatus.PARTIAL_SUCCESS:
            if missing_steps:
                recs.append(
                    NextActionRecommendation(
                        action=RecommendedAction.EVALUATE_CHECKPOINT_RESUME,
                        rationale="Tamamlanmamış plan adımları için mevcut checkpoint üzerinden devam değerlendirilebilir.",
                    )
                )
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.RUN_TARGETED_VERIFICATION,
                    rationale="Eksik kabul kriterleri için hedefli doğrulama yapılmalıdır.",
                )
            )
        else:  # FAILED
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.INSPECT_FAILED_STEP,
                    rationale="Başarısız kabul kriteri veya plan adımı incelenmelidir.",
                )
            )
            recs.append(
                NextActionRecommendation(
                    action=RecommendedAction.EVALUATE_PROVIDER_RETRY,
                    rationale="Ortak AttemptBudget sınırları dahilinde mevcut Provider Manager üzerinden yeniden deneme uygunluğu değerlendirilebilir.",
                )
            )

        # 11. Kontrollü, otomatik kaydedilmeyen ExperienceProposal
        successful_methods = tuple(
            f"step:{sid}" for sid in result.completed_step_ids if sid in step_map
        )
        failed_methods = tuple(
            f"criterion:{c.criterion_id}" for c in criteria_evals if c.status != CriterionStatus.VERIFIED
        )
        failure_reasons = tuple(
            redact_text(r) for r in (*security_violations, *plan_violations)
        )
        candidate_lessons: list[str] = []
        if final_status == EvaluationStatus.VERIFIED_SUCCESS:
            candidate_lessons.append(
                f"{plan.process_tier.value} stratejisi bu görevde bağımsız kanıtlarla doğrulandı (evrensel kural değildir)."
            )
        elif failure_reasons:
            candidate_lessons.append(f"Doğrulama engeli: {failure_reasons[0]}")

        proposal = ExperienceProposal(
            proposal_id=f"exp-prop-{uuid.uuid4().hex[:10]}",
            task_id=envelope.task_id,
            workspace_key=real_ws_key,
            project_id=analysis.project_id,
            task_type=analysis.profile.task_type,
            strategy_tier=plan.process_tier.value,
            evaluation_status=final_status,
            successful_methods=successful_methods,
            failed_methods=failed_methods,
            failure_reasons=failure_reasons,
            evidence_refs=tuple(ev.evidence_id for ev in accepted_evidence),
            candidate_lessons=tuple(candidate_lessons),
            verified_experience=False,
            auto_persisted=False,
            auto_promoted_to_knowledge=False,
            universal_rule=False,
        )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        return EvaluationReport(
            evaluation_id=f"eval-{uuid.uuid4().hex[:10]}",
            task_id=envelope.task_id,
            workspace_key=real_ws_key,
            project_id=analysis.project_id,
            plan_id=plan.plan_id,
            status=final_status,
            is_full_success=final_status.is_full_success,
            provider_reported_success=result.provider_reported_success,
            plan_integrity_valid=plan_hash_ok,
            trusted_plan_reference_verified=trusted_ref_ok,
            security_violations=tuple(redact_text(v) for v in security_violations),
            plan_violations=tuple(redact_text(v) for v in plan_violations),
            criteria_evaluations=tuple(criteria_evals),
            evidence_findings=tuple(findings),
            runtime_added_requirements=tuple(redact_text(r) for r in result.runtime_added_requirements),
            quality_assessment=quality,
            recommendations=tuple(recs),
            experience_proposal=proposal,
            model_based_review_recommended=(final_status == EvaluationStatus.NEEDS_REVIEW),
            evaluation_duration_ms=duration_ms,
            remote_model_calls=0,
            execution_authority_granted=False,
        )
