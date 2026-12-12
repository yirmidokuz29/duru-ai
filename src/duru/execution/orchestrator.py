"""Duru.ai görev orkestratörü (`TaskOrchestrator`).

Amaç:
    Görev kuyruğu (`tasks/inbox`), öncelik tabanlı otomatik sağlayıcı geçişi,
    yeniden deneme/bekleme süreleri, sonsuz döngü koruması, yarım kalan
    görevlerin `HandoffPacket` ile devredilmesi, çökme kurtarma, çift çalıştırma
    engeli, yetkilendirme güvenli duruşu ve görev sonu doğrulamayı tek noktada
    yönetmek.

Çalışma Biçimi:
    Her görev çalıştırmasında `TaskStore.try_claim_task` ile atomik sahiplik
    alır, `WorkspaceLockManager` ile çalışma alanı çakışmalarını engeller,
    `SystemConfig.ordered_providers()` sırasına göre sağlayıcıları dener,
    her adımda checkpoint kaydeder ve görev bittiğinde `VerificationRunner`
    geçmeden görevi `COMPLETED` olarak işaretlemez.
"""

from __future__ import annotations

import inspect
import time
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from duru.providers.base import ProviderExecutionResult
from duru.providers.registry import ProviderRegistry

from duru.intelligence.ai_memory_startup import prepare_provider_envelope, startup_root
from duru.governance.audit import AuditLogger
from duru.core.budget import AttemptBudget, AttemptKind
from duru.core.protocols import CircuitBreaker, QuotaTracker, RateLimiter, get_factory  # injected via Composition Root
from duru.core.config import SystemConfig
from duru.core.errors import (
    BudgetExhaustedError,
    DuplicateTaskExecutionError,
    ErrorCategory,
    LeaseLostError,
    classify_error,
)
from duru.data.handoff import build_handoff_packet, snapshot_workspace_files
from duru.execution.inbox import InboxWatcher
from duru.data.lock_manager import WorkspaceLockManager
from duru.data.memory_store import ProjectMemoryStore
from duru.core.models import (
    CheckpointRecord,
    DuruPaths,
    HandoffPacket,
    PermissionLevel,
    TaskEnvelope,
    TaskResultReport,
    TaskStatus,
    VerificationSummary,
    validate_permission,
)
from duru.execution.tool_registry import ToolCallContext, ToolPermissionError
from duru.governance.path_guard import merge_protected_paths, normalize_path, workspace_key_for
from duru.governance.redaction import redact_text
from duru.data.task_store import DatabaseHandle, TaskStore
from duru.execution.task_plan import TaskPlans, compile_steps
from duru.execution.verifier import VerificationRunner


_AUTO_AI_MEMORY = object()

_APPROVAL_PATTERNS: tuple[str, ...] = (
    "rm -rf",
    "del /s",
    "rmdir /s",
    "format ",
    "git push",
    "firewall",
    "netsh ",
    "reg add",
    "registry",
    "disable_sandbox",
)


def classify_approval_requirement(envelope: TaskEnvelope) -> tuple[bool, str | None]:
    """Görevin çalıştırılmadan önce kullanıcı onayı (`NEEDS_APPROVAL`) gerektirip gerektirmediğini belirler."""
    if envelope.allow_paid:
        return True, "Görev ücretli API kullanımına (`allow_paid=true`) izin istiyor."
    combined = "\n".join([envelope.title, envelope.goal, *envelope.planned_steps, *envelope.acceptance_criteria])
    lowered = combined.lower()
    for pat in _APPROVAL_PATTERNS:
        if pat in lowered:
            return True, f"Yüksek riskli işlem kalıbı tespit edildi: {pat.strip()!r}"
    return False, None


class TaskOrchestrator:
    """Duru.ai bağımsız görev yönetim ve sağlayıcı devir motoru."""

    def __init__(
        self,
        *,
        paths: DuruPaths,
        config: SystemConfig,
        registry: ProviderRegistry,
        verifier: VerificationRunner | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        worker_id: str | None = None,
        ai_memory_source: Path | None | object = _AUTO_AI_MEMORY,
        skill_registry: Any = None,
        approval_authority: Any = None,
        default_task_permissions: frozenset[PermissionLevel] | None = None,
        system_permission_ceiling: frozenset[PermissionLevel] | None = None,
    ) -> None:
        self._ai_memory_source = ai_memory_source
        self._skill_registry = skill_registry
        self._approval_authority = approval_authority
        self._system_permission_ceiling: frozenset[PermissionLevel] = (
            frozenset(system_permission_ceiling)
            if system_permission_ceiling is not None
            else frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE})
        )
        # En az yetki (Least Privilege): taban varsayılan yalnızca READ_ONLY.
        base_default = (
            frozenset(default_task_permissions)
            if default_task_permissions is not None
            else frozenset({PermissionLevel.READ_ONLY})
        )
        self._default_task_permissions: frozenset[PermissionLevel] = (
            base_default & self._system_permission_ceiling
        )
        self._task_tool_policies: dict[str, dict[str, Any]] = {}
        self.paths = paths
        self.paths.ensure_dirs()
        self.config = config
        self.registry = registry
        self.clock = clock or time.time
        self.sleep_fn = sleep_fn or (lambda _secs: None)
        self.worker_id = worker_id or f"worker-{uuid.uuid4().hex[:8]}"

        self.db = DatabaseHandle(self.paths.db_path)
        self.task_store = TaskStore(self.paths, self.db)
        self.audit = AuditLogger(self.paths.audit_log_path)
        self.circuit_breaker = get_factory("circuit_breaker")(self.db, clock=self.clock)
        self.lock_manager = WorkspaceLockManager(
            self.db,
            self.paths.locks_dir,
            protected_paths=self.config.protected_paths,
            clock=self.clock,
        )
        self.memory_store = ProjectMemoryStore(
            self.db, self.paths.project_memory_json_path
        )
        self.inbox = InboxWatcher(
            self.paths, self.task_store, self.lock_manager, self.audit
        )
        self.verifier = verifier or VerificationRunner()
        self.plans = TaskPlans(self)
        self._approved_tasks: set[str] = set()
        self._intelligence_artifacts: dict[str, dict[str, Any]] = {}
        self._pending_intel_options: dict[str, dict[str, Any]] = {}

    def get_intelligence_artifacts(self, task_id: str) -> dict[str, Any] | None:
        """Görev için run_task sırasında üretilen Intelligence Layer çıktılarını döndürür."""
        return self._intelligence_artifacts.get(task_id)

    def set_task_tool_policy(
        self,
        task_id: str,
        *,
        granted_permissions: frozenset[PermissionLevel],
        skill_id: str | None = None,
        skill_version: str | None = None,
        approval_ref: str | None = None,
        user_approved: bool = False,
        project_id: str | None = None,
    ) -> None:
        """Görev için güvenilir çalışma zamanı araç yetki politikasını kaydeder (model/sağlayıcı değiştiremez)."""
        self._task_tool_policies[task_id] = {
            "granted_permissions": frozenset(granted_permissions),
            "skill_id": skill_id,
            "skill_version": skill_version,
            "approval_ref": approval_ref,
            "user_approved": bool(user_approved),
            "project_id": project_id,
        }

    def _resolve_trusted_task_permissions(
        self,
        task_id: str,
    ) -> tuple[frozenset[PermissionLevel], str | None, str | None, str | None, bool, str | None]:
        """En az yetki (Least Privilege) ilkesiyle güvenilir görev izinlerini çözer.

        Kurallar:
            - Taban varsayılan yalnızca READ_ONLY'dir.
            - ANALYSIS, RESEARCH ve PLANNING görevleri kesinlikle READ_ONLY ile daraltılır.
            - TaskClassifier çıktısı tek başına yetki genişletmez; yalnızca daraltıcı güvenlik girdisidir.
            - WORKSPACE_WRITE için güvenilir görev politikası (`set_task_tool_policy`) veya
              açık kullanıcı onayı gerekir; hiçbir zaman sistem izin tavanını aşamaz.
            - SYSTEM_OPS için SUBPROCESS_BOUNDED otomatik verilmez; açık politika + kullanıcı onayı +
              sistem tavanı gerekir.
        """
        from duru.intelligence.task_classifier import TaskCategory

        policy = self._task_tool_policies.get(task_id)
        if policy is not None:
            granted = set(policy["granted_permissions"])
            skill_id = policy.get("skill_id")
            skill_version = policy.get("skill_version")
            approval_ref = policy.get("approval_ref")
            user_approved = bool(policy.get("user_approved", False)) or (task_id in self._approved_tasks)
            project_id = policy.get("project_id")
        else:
            granted = set(self._default_task_permissions)
            skill_id = None
            skill_version = None
            approval_ref = None
            user_approved = task_id in self._approved_tasks
            project_id = None

        intel_state = self._intelligence_artifacts.get(task_id, {})
        analysis = intel_state.get("analysis")
        category = getattr(analysis, "category", None)
        risk_level = getattr(analysis, "risk_level", "low")

        # Not: Genel/kapsamsız `approve_task(task_id)` tek başına ASLA örtük
        # WORKSPACE_WRITE yetkisi vermez. WORKSPACE_WRITE yalnızca açık görev politikası
        # (`set_task_tool_policy`) veya kimlik doğrulamalı kapsamlı onay
        # (`approve_task_with_scope`) ile verilebilir.

        # TaskClassifier yalnızca daraltıcı güvenlik girdisidir:
        if category in (TaskCategory.ANALYSIS, TaskCategory.RESEARCH, TaskCategory.PLANNING):
            granted &= {PermissionLevel.READ_ONLY}

        # SYSTEM_OPS / SUBPROCESS_BOUNDED: otomatik verilmez, açık politika + kullanıcı onayı zorunlu.
        if PermissionLevel.SUBPROCESS_BOUNDED in granted and (policy is None or not user_approved):
            granted.discard(PermissionLevel.SUBPROCESS_BOUNDED)
        if category == TaskCategory.SYSTEM_OPS and risk_level == "high" and not user_approved:
            granted.discard(PermissionLevel.WORKSPACE_WRITE)
            granted.discard(PermissionLevel.SUBPROCESS_BOUNDED)

        # Son değişmez: hiçbir görev izni sistem izin tavanını aşamaz.
        granted &= set(self._system_permission_ceiling)
        return frozenset(granted), skill_id, skill_version, approval_ref, user_approved, project_id

    def _build_trusted_tool_gateway(
        self,
        envelope: TaskEnvelope,
        adapter: Any,
        workspace_dir: Path,
    ) -> Any:
        """Sağlayıcıdan bağımsız, güvenilir `ToolCallContext` ve merkezi `ToolGateway` üretir."""
        provider_id = getattr(adapter, "provider_id", "")
        if not isinstance(provider_id, str) or not provider_id.strip():
            raise ToolPermissionError("Güvenilir provider_id olmadan ToolGateway oluşturulamaz.")

        granted, skill_id, skill_version, approval_ref, user_approved, project_id = (
            self._resolve_trusted_task_permissions(envelope.task_id)
        )

        ws_resolved = workspace_dir.resolve()
        ws_key = workspace_key_for(normalize_path(ws_resolved))
        ai_mem = self._resolve_ai_memory_source()
        extra_prot: tuple[Path, ...] = (ai_mem,) if isinstance(ai_mem, Path) else ()
        protected = merge_protected_paths(
            self.config.protected_paths,
            include_defaults=True,
            extra_paths=extra_prot,
        )

        ctx = ToolCallContext(
            task_id=envelope.task_id,
            workspace_path=str(ws_resolved),
            workspace_key=ws_key,
            project_id=project_id,
            granted_permissions=granted,
            provider_id=provider_id,
            user_approved=user_approved,
            approval_ref=approval_ref,
            skill_id=skill_id,
            skill_version=skill_version,
            now_epoch=self.clock(),
            protected_paths=protected,
        )
        return get_factory("tool_gateway")(
            workspace_dir=ws_resolved,
            context=ctx,
            audit_logger=self.audit,
            skill_registry=self._skill_registry,
            approval_authority=self._approval_authority,
        )

    def _resolve_ai_memory_source(self) -> Path | None:
        """Doğrulanacak AI-Memory kökünü çözer (üretim ve staging kurulumlarında varsayılan olarak aktiftir)."""
        raw_source = getattr(self, "_ai_memory_source", _AUTO_AI_MEMORY)
        if raw_source is _AUTO_AI_MEMORY:
            return startup_root()
        return raw_source  # type: ignore[return-value]

    def _halt_ai_memory_policy(
        self,
        task_id: str,
        envelope: TaskEnvelope,
        reason: str,
        *,
        attempt_count: int | None = None,
        handoff_count: int | None = None,
        provider_id: str | None = None,
        provider_attempts: list[dict[str, Any]] | None = None,
        completed_steps: list[str] | None = None,
        remaining_steps: list[str] | None = None,
        workspace_dir: Path | None = None,
    ) -> TaskResultReport:
        """AI-Memory Kırmızı Kural / güven doğrulaması başarısız olduğunda görevi FAILED_POLICY yapar ve SQLite lease'ini temizler."""
        self.task_store.update_progress(
            task_id,
            status=TaskStatus.FAILED_POLICY,
            current_provider=provider_id,
            attempt_count=attempt_count,
            handoff_count=handoff_count,
            last_error_category=ErrorCategory.POLICY_BLOCK,
            last_error_message=reason,
            clear_lease=True,
        )
        touched_files: list[str] = []
        if workspace_dir is not None and workspace_dir.exists():
            touched_files, _ = snapshot_workspace_files(workspace_dir)
        report = TaskResultReport(
            task_id=task_id,
            status=TaskStatus.FAILED_POLICY,
            goal=envelope.goal,
            final_provider=None,
            provider_attempts=list(provider_attempts or []),
            handoff_count=handoff_count or 0,
            completed_steps=list(completed_steps or []),
            remaining_steps=list(remaining_steps or []),
            touched_files=touched_files,
            failure_category=ErrorCategory.POLICY_BLOCK,
            failure_reason=reason,
            created_at=envelope.created_at,
        )
        self.task_store.finalize_report(report)
        self.task_store.record_event(
            task_id, "ai_memory_startup_blocked", provider_id=provider_id, payload={"reason": reason}
        )
        self.audit.log(
            "ai_memory_startup_blocked",
            task_id=task_id,
            provider_id=provider_id,
            details={"reason": reason},
        )
        return report

    def submit_task(
        self,
        envelope: TaskEnvelope,
        *,
        enforce_approval_check: bool = False,
        plan: object = None,
    ) -> str:
        """Görevi doğrular ve kalıcı kuyruğa ekler (`enforce_approval_check` ile onay kapısı açılır)."""
        self.lock_manager.assert_not_protected(envelope.workspace_path)
        children = compile_steps(envelope, plan) if plan is not None else []
        for child, _ in children:
            self.verifier.validate_check_names(child.metadata["verification_checks"])
        initial_status = TaskStatus.QUEUED
        if children:
            initial_status = TaskStatus.PENDING
        approval_reason: str | None = None
        if enforce_approval_check:
            needs_approval, approval_reason = classify_approval_requirement(envelope)
            for child, _ in children:
                if needs_approval:
                    break
                needs_approval, approval_reason = classify_approval_requirement(child)
            if needs_approval:
                initial_status = TaskStatus.NEEDS_APPROVAL

        if children:
            task_id = self.task_store.enqueue_plan(envelope, children, initial_status=initial_status)
        else:
            task_id = self.task_store.enqueue(envelope, initial_status=initial_status)
        self.task_store.record_event(
            task_id,
            "task_submitted",
            payload={
                "title": envelope.title,
                "status": initial_status.value,
                "approval_reason": approval_reason,
            },
        )
        self.audit.log(
            "task_submitted",
            task_id=task_id,
            details={
                "title": envelope.title,
                "status": initial_status.value,
                "approval_reason": approval_reason,
            },
        )
        return task_id

    def approve_task(self, task_id: str) -> bool:
        """Onay bekleyen (`NEEDS_APPROVAL`) görevi onaylayarak kuyruğa alır (örtük yazma izni vermez)."""
        approved = self.task_store.approve_task(task_id)
        if approved:
            self._approved_tasks.add(task_id)
            self.task_store.record_event(task_id, "task_approved")
            self.audit.log("task_approved", task_id=task_id)
        return approved

    def approve_task_with_scope(
        self,
        task_id: str,
        *,
        granted_permissions: frozenset[PermissionLevel],
        actor_id: str,
        approval_ref: str | None = None,
    ) -> tuple[bool, frozenset[PermissionLevel]]:
        """Kimlik doğrulamalı insan onayını kesin `task_id` ve izin kapsamına bağlar (tavanla sınırlı)."""
        if not actor_id or not actor_id.strip():
            return False, frozenset()
        row = self.task_store.get_task_row(task_id)
        if row is None:
            return False, frozenset()

        validated = frozenset(validate_permission(p) for p in granted_permissions)
        bounded = validated & self._system_permission_ceiling
        existing = self._task_tool_policies.get(task_id, {})
        self._task_tool_policies[task_id] = {
            "granted_permissions": bounded,
            "skill_id": existing.get("skill_id"),
            "skill_version": existing.get("skill_version"),
            "approval_ref": approval_ref,
            "user_approved": True,
            "project_id": existing.get("project_id"),
            "actor_id": actor_id.strip(),
        }
        self._approved_tasks.add(task_id)
        if str(row.get("status")) == TaskStatus.NEEDS_APPROVAL.value:
            self.task_store.approve_task(task_id)
        self.task_store.record_event(
            task_id,
            "task_approved_with_scope",
            payload={
                "actor_id": actor_id.strip(),
                "granted_permissions": sorted(p.value for p in bounded),
                "approval_ref": approval_ref,
            },
        )
        self.audit.log(
            "task_approved_with_scope",
            task_id=task_id,
            details={
                "actor_id": actor_id.strip(),
                "granted_permissions": sorted(p.value for p in bounded),
                "approval_ref": approval_ref,
            },
        )
        return True, bounded

    def cancel_task(self, task_id: str, *, reason: str = "Kullanıcı tarafından iptal edildi.") -> bool:
        """Görevi (ve ana plan ise alt görevlerini) güvenli şekilde durdurur, olası kilidi bırakır ve iptal raporlarını yazar."""
        row = self.task_store.get_task_row(task_id)
        if row is None:
            return False
        pre_children = {
            str(child["task_id"]): child for child in self.task_store.plan_children(task_id)
        }
        cancelled_ids = self.task_store.cancel_task(task_id, reason=reason)
        if not cancelled_ids:
            return False

        envelope = self.task_store.get_envelope(task_id)
        workspace_dir = Path(envelope.workspace_path)
        for cid in cancelled_ids:
            owner = (
                row.get("lease_owner")
                if cid == task_id
                else pre_children.get(cid, {}).get("lease_owner")
            )
            if owner:
                self.lock_manager.release(workspace_dir, task_id=cid, worker_id=str(owner))
            else:
                self.lock_manager.release(workspace_dir, task_id=cid, worker_id=self.worker_id)

        report = TaskResultReport(
            task_id=task_id,
            status=TaskStatus.CANCELLED,
            goal=envelope.goal,
            final_provider=row.get("current_provider"),
            handoff_count=int(row.get("handoff_count") or 0),
            failure_reason=redact_text(reason),
            created_at=envelope.created_at,
        )
        self.task_store.finalize_report(report)
        self.task_store.record_event(task_id, "task_cancelled", payload={"reason": reason})
        self.audit.log("task_cancelled", task_id=task_id, details={"reason": reason})

        for child_id in cancelled_ids[1:]:
            child_before = pre_children.get(child_id, {})
            child_env = self.task_store.get_envelope(child_id)
            child_report = TaskResultReport(
                task_id=child_id,
                status=TaskStatus.CANCELLED,
                goal=child_env.goal,
                final_provider=child_before.get("current_provider"),
                handoff_count=int(child_before.get("handoff_count") or 0),
                failure_reason=redact_text(reason),
                created_at=child_env.created_at,
            )
            self.task_store.finalize_report(child_report)
            self.task_store.record_event(
                child_id,
                "task_cancelled",
                payload={"reason": reason, "parent_task_id": task_id},
            )
            self.audit.log(
                "task_cancelled",
                task_id=child_id,
                details={"reason": reason, "parent_task_id": task_id},
            )
        return True

    def ingest_inbox(self) -> list[str]:
        """`tasks/inbox/` içindeki tüm geçerli görev dosyalarını kuyruğa alır."""
        return self.inbox.ingest_all()

    def recover_interrupted_tasks(
        self, *, dead_worker_ids: set[str] | None = None
    ) -> list[str]:
        """Beklenmedik kapanma sonrası yarım kalan `RUNNING` görevleri ve kilitleri kurtarır."""
        released_locks = self.lock_manager.release_stale_locks(
            dead_worker_ids=dead_worker_ids
        )
        interrupted = self.task_store.find_interrupted_running_tasks(
            now_ts=self.clock(), dead_worker_ids=dead_worker_ids
        )
        recovered_ids: list[str] = []
        for row in interrupted:
            task_id = str(row["task_id"])
            envelope = self.task_store.get_envelope(task_id)
            workspace_dir = Path(envelope.workspace_path)
            latest_cp = self.task_store.get_latest_checkpoint(task_id)
            latest_handoff = self.task_store.get_latest_handoff(task_id)

            completed_steps = (
                list(latest_cp.completed_steps)
                if latest_cp
                else list(latest_handoff.completed_steps)
                if latest_handoff
                else []
            )
            remaining_steps = (
                list(latest_cp.remaining_steps)
                if latest_cp and latest_cp.remaining_steps
                else [
                    step
                    for step in envelope.planned_steps
                    if step not in completed_steps
                ]
            )

            def _build_packet(item: dict[str, Any], next_ver: int) -> HandoffPacket:
                return build_handoff_packet(
                    envelope=envelope,
                    handoff_version=next_ver,
                    previous_provider=str(item.get("current_provider") or "interrupted_worker"),
                    failure_category=ErrorCategory.RUNTIME_ERROR,
                    failure_reason="Uygulama beklenmedik şekilde kapandı; görev kurtarıldı.",
                    completed_steps=completed_steps,
                    remaining_steps=remaining_steps,
                    checkpoint=latest_cp,
                    workspace_dir=workspace_dir,
                    project_memory_snapshot=self.memory_store.get_snapshot(workspace_dir),
                    last_output_summary=latest_cp.summary if latest_cp else "",
                )

            outcome, item, packet = self.task_store.recover_interrupted_task_atomic(
                task_id,
                now_ts=self.clock(),
                dead_worker_ids=dead_worker_ids,
                max_handoffs=self.config.max_handoffs_per_task,
                max_total_attempts=self.config.max_total_attempts_per_task,
                packet_builder=_build_packet,
            )
            if outcome == "skipped" or item is None:
                continue
            if outcome == "exhausted":
                disk_files, _ = snapshot_workspace_files(workspace_dir)
                exhausted_reason = (
                    f"Kurtarma sırasında görev sınırları doldu "
                    f"(handoff={item['handoff_count']}/{self.config.max_handoffs_per_task}, "
                    f"deneme={item['attempt_count']}/{self.config.max_total_attempts_per_task})."
                )
                report = TaskResultReport(
                    task_id=task_id,
                    status=TaskStatus.FAILED_EXHAUSTED,
                    goal=envelope.goal,
                    final_provider=item.get("current_provider"),
                    handoff_count=int(item["handoff_count"]),
                    completed_steps=completed_steps,
                    remaining_steps=remaining_steps,
                    touched_files=disk_files,
                    failure_category=ErrorCategory.RUNTIME_ERROR,
                    failure_reason=exhausted_reason,
                    created_at=envelope.created_at,
                )
                self.task_store.finalize_report(report)
                self.task_store.record_event(
                    task_id,
                    "task_recovery_exhausted",
                    payload={
                        "handoff_count": int(item["handoff_count"]),
                        "attempt_count": int(item["attempt_count"]),
                    },
                )
                self.audit.log(
                    "task_recovery_exhausted",
                    task_id=task_id,
                    details={"reason": exhausted_reason},
                )
                continue

            assert packet is not None
            self.task_store.record_event(
                task_id,
                "task_recovered",
                payload={
                    "released_stale_locks": released_locks,
                    "handoff_version": packet.handoff_version,
                },
            )
            self.audit.log(
                "task_recovered",
                task_id=task_id,
                details={
                    "previous_worker": item.get("lease_owner"),
                    "released_stale_locks": released_locks,
                    "touched_files": packet.touched_files,
                },
            )
            recovered_ids.append(task_id)
        return recovered_ids

    def run_task(self, task_id: str) -> TaskResultReport:
        """Tek bir görevi öncelik sırası, hata sınıflandırma ve handoff ile yürütür."""
        row = self.task_store.try_claim_task(
            task_id,
            worker_id=self.worker_id,
            lease_ttl_seconds=self.config.lease_ttl_seconds,
            now_ts=self.clock(),
        )
        envelope = self.task_store.get_envelope(task_id)
        workspace_dir = Path(envelope.workspace_path)
        source = self._resolve_ai_memory_source()
        if source is not None:
            try:
                prepare_provider_envelope(source, envelope)
            except (OSError, ValueError) as exc:
                reason = "PROTOKOL TAMAMLANAMADI: " + redact_text(str(exc))
                return self._halt_ai_memory_policy(
                    task_id,
                    envelope,
                    reason,
                    attempt_count=int(row["attempt_count"]),
                    handoff_count=int(row["handoff_count"]),
                )

        # Faz 3.3.6 — Zorunlu Intelligence Layer yürütme öncesi güvenlik ve planlama kapısı (fail-closed)
        intel_opts = self._pending_intel_options.pop(task_id, {})
        intel_state, halt_report = self._run_intelligence_precheck(
            task_id,
            row,
            envelope,
            user_confirmed=bool(intel_opts.get("user_confirmed", False) or (task_id in self._approved_tasks)),
            working_memory=intel_opts.get("working_memory"),
            project_memory=intel_opts.get("project_memory"),
            episodic_memory=intel_opts.get("episodic_memory"),
            knowledge_store=intel_opts.get("knowledge_store"),
            ai_memory_reader=intel_opts.get("ai_memory_reader"),
            extra_evidence=tuple(intel_opts.get("extra_evidence", ())),
            strict_clarify=bool(intel_opts.get("strict_clarify", False)),
        )
        if halt_report is not None:
            return halt_report

        try:
            self.lock_manager.acquire(
                workspace_dir,
                task_id=task_id,
                worker_id=self.worker_id,
                ttl_seconds=self.config.lease_ttl_seconds,
            )
        except Exception as exc:
            self.task_store.release_claim_to_queued(task_id)
            self.audit.log(
                "lock_conflict",
                task_id=task_id,
                details={"workspace": str(workspace_dir), "reason": str(exc)},
            )
            raise

        self.audit.log("task_started", task_id=task_id, details={"worker_id": self.worker_id})
        stopped = threading.Event()
        heartbeat = threading.Thread(target=self._keep_lease, args=(task_id, stopped), daemon=True)
        heartbeat.start()
        try:
            report = self._execute_claimed_task(task_id, row, envelope, workspace_dir)
        finally:
            stopped.set()
            heartbeat.join()
            self.lock_manager.release(
                workspace_dir, task_id=task_id, worker_id=self.worker_id
            )

        # Faz 3.3.6 — Zorunlu Intelligence Layer sonuç değerlendirme aşaması
        self._run_intelligence_post_eval(
            task_id,
            envelope,
            report,
            intel_state,
            user_confirmed=bool(intel_opts.get("user_confirmed", False) or (task_id in self._approved_tasks)),
            extra_evidence=tuple(intel_opts.get("extra_evidence", ())),
        )
        return report

    def _keep_lease(self, task_id: str, stopped: threading.Event) -> None:
        interval = min(10.0, self.config.lease_ttl_seconds / 4)
        while not stopped.wait(interval):
            self.task_store.renew_lease(
                task_id, worker_id=self.worker_id,
                lease_ttl_seconds=self.config.lease_ttl_seconds, now_ts=self.clock(),
            )

    def _execute_claimed_task(
        self,
        task_id: str,
        row: dict[str, Any],
        envelope: TaskEnvelope,
        workspace_dir: Path,
    ) -> TaskResultReport:
        latest_cp = self.task_store.get_latest_checkpoint(task_id)
        current_handoff = self.task_store.get_latest_handoff(task_id)

        completed_steps: list[str] = (
            list(current_handoff.completed_steps)
            if current_handoff
            else list(latest_cp.completed_steps)
            if latest_cp
            else []
        )
        remaining_steps: list[str] = (
            list(current_handoff.remaining_steps)
            if current_handoff and current_handoff.remaining_steps
            else list(latest_cp.remaining_steps)
            if latest_cp and latest_cp.remaining_steps
            else [s for s in envelope.planned_steps if s not in completed_steps]
        )

        budget = AttemptBudget(
            task_store=self.task_store,
            task_id=task_id,
            worker_id=self.worker_id,
            max_attempts=self.config.max_total_attempts_per_task,
            initial_used=int(row["attempt_count"]),
            clock=self.clock,
        )
        handoff_count = int(row["handoff_count"])
        step_index = int(latest_cp.step_index) if latest_cp else 0
        provider_attempts: list[dict[str, Any]] = []
        last_error_category: ErrorCategory | None = None
        last_error_message: str | None = None
        last_output_summary = current_handoff.last_output_summary if current_handoff else ""
        test_results: list[dict[str, Any]] = (
            list(current_handoff.test_results) if current_handoff else []
        )
        exhausted = False

        eligible_list = self.registry.iter_eligible(
            self.config, allow_paid=envelope.allow_paid
        )

        for cfg_entry, adapter in eligible_list:
            if not self.circuit_breaker.is_available(cfg_entry.id):
                state = self.circuit_breaker.get_state(cfg_entry.id)
                provider_attempts.append(
                    {
                        "provider_id": cfg_entry.id,
                        "outcome": f"skipped_{state.status.lower()}",
                        "error_category": str(state.last_error_category)
                        if state.last_error_category
                        else None,
                    }
                )
                continue

            if budget.remaining <= 0:
                exhausted = True
                break

            self.audit.log(
                "provider_selected",
                task_id=task_id,
                provider_id=cfg_entry.id,
                details={"priority": cfg_entry.priority, "has_handoff": current_handoff is not None},
            )

            # Sağlayıcı başına görevde en fazla 1 health_check (gereksiz tekrar yok)
            if not adapter.health_check():
                try:
                    budget.reserve(
                        AttemptKind.HEALTH_CHECK_ATTEMPT,
                        provider_id=cfg_entry.id,
                        detail="health_check_failed",
                    )
                except BudgetExhaustedError:
                    exhausted = True
                    break
                last_error_category = ErrorCategory.CONNECTION_ERROR
                last_error_message = f"{cfg_entry.id} sağlık kontrolünden geçemedi."
                self.circuit_breaker.record_failure(
                    cfg_entry.id,
                    category=ErrorCategory.CONNECTION_ERROR,
                    message=last_error_message,
                    cooldown_seconds=cfg_entry.cooldown_seconds,
                )
                self.task_store.update_progress(
                    task_id,
                    status=TaskStatus.RUNNING,
                    current_provider=cfg_entry.id,
                    last_error_category=last_error_category,
                    last_error_message=last_error_message,
                )
                provider_attempts.append(
                    {
                        "provider_id": cfg_entry.id,
                        "outcome": "health_check_failed",
                        "error_category": ErrorCategory.CONNECTION_ERROR.value,
                    }
                )
                self.audit.log(
                    "provider_failed",
                    task_id=task_id,
                    provider_id=cfg_entry.id,
                    details={
                        "attempt_kind": AttemptKind.HEALTH_CHECK_ATTEMPT.value,
                        "category": ErrorCategory.CONNECTION_ERROR.value,
                        "reason": last_error_message,
                    },
                )
                continue

            provider_failed_terminal = False
            for retry_idx in range(cfg_entry.max_retries + 1):
                if budget.remaining <= 0:
                    exhausted = True
                    provider_failed_terminal = True
                    break

                self.task_store.renew_lease(
                    task_id,
                    worker_id=self.worker_id,
                    lease_ttl_seconds=self.config.lease_ttl_seconds,
                    now_ts=self.clock(),
                )
                self.task_store.update_progress(
                    task_id,
                    status=TaskStatus.RUNNING,
                    current_provider=cfg_entry.id,
                )

                self.task_store.record_event(
                    task_id, "provider_attempt_started", provider_id=cfg_entry.id,
                    payload={"retry_index": retry_idx},
                )
                try:
                    result = self._safe_execute(
                        adapter, envelope, current_handoff, workspace_dir, budget=budget
                    )
                except BudgetExhaustedError:
                    exhausted = True
                    provider_failed_terminal = True
                    break
                latest_row = self.task_store.get_task_row(task_id)
                if latest_row is not None and latest_row["status"] == TaskStatus.CANCELLED:
                    raise DuplicateTaskExecutionError("Sağlayıcı döndüğünde görev iptal edilmişti.")
                if result.summary:
                    last_output_summary = redact_text(result.summary)

                # Kısmi ilerleme ve dosya snapshot'ını her çağrıdan sonra koru
                if result.completed_steps or result.touched_files:
                    for step in result.completed_steps:
                        if step not in completed_steps:
                            completed_steps.append(step)
                    if result.remaining_steps:
                        remaining_steps = [
                            s for s in result.remaining_steps if s not in completed_steps
                        ]
                    else:
                        remaining_steps = [
                            s for s in remaining_steps if s not in completed_steps
                        ]
                    step_index += 1
                    disk_files, disk_checksums = snapshot_workspace_files(workspace_dir)
                    cp = CheckpointRecord(
                        task_id=task_id,
                        step_index=step_index,
                        provider_id=cfg_entry.id,
                        completed_steps=list(completed_steps),
                        remaining_steps=list(remaining_steps),
                        touched_files=disk_files,
                        file_checksums=disk_checksums,
                        summary=last_output_summary,
                    )
                    self.task_store.save_checkpoint(cp)
                    latest_cp = cp
                    self.audit.log(
                        "checkpoint_saved",
                        task_id=task_id,
                        provider_id=cfg_entry.id,
                        details={"step_index": step_index, "touched_files": disk_files},
                    )

                if result.succeeded or result.tool_round_limit_reached:
                    if result.succeeded:
                        self.circuit_breaker.record_success(cfg_entry.id)
                    verification = self.verifier.verify(
                        envelope,
                        workspace_dir,
                        provider_reported_success=result.succeeded,
                        tool_round_files=result.touched_files if result.tool_round_limit_reached else None,
                    )
                    if verification.passed:
                        outcome_label = "completed"
                        if result.tool_round_limit_reached and not result.succeeded:
                            self.circuit_breaker.record_success(cfg_entry.id)
                            outcome_label = "completed_after_tool_round_verification"
                            self.audit.log(
                                "tool_round_limit_verified",
                                task_id=task_id,
                                provider_id=cfg_entry.id,
                                details={"touched_files": list(result.touched_files)},
                            )
                        provider_attempts.append(
                            {"provider_id": cfg_entry.id, "outcome": outcome_label}
                        )
                        disk_files, _ = snapshot_workspace_files(workspace_dir)
                        if result.tool_round_limit_reached and not completed_steps and envelope.planned_steps:
                            completed_steps = list(envelope.planned_steps)
                            remaining_steps = []
                        self.task_store.update_progress(
                            task_id,
                            status=TaskStatus.COMPLETED,
                            current_provider=cfg_entry.id,
                            handoff_count=handoff_count,
                            clear_lease=True,
                        )
                        self.memory_store.record(
                            workspace_dir,
                            entry_type="task_completed",
                            task_id=task_id,
                            content={
                                "title": envelope.title,
                                "provider_id": cfg_entry.id,
                                "summary": last_output_summary or verification.summary,
                                "completed_steps": completed_steps,
                                "touched_files": disk_files,
                            },
                        )
                        report = TaskResultReport(
                            task_id=task_id,
                            status=TaskStatus.COMPLETED,
                            goal=envelope.goal,
                            final_provider=cfg_entry.id,
                            provider_attempts=provider_attempts,
                            handoff_count=handoff_count,
                            completed_steps=completed_steps,
                            remaining_steps=remaining_steps,
                            touched_files=disk_files,
                            verification=verification,
                            created_at=envelope.created_at,
                        )
                        self.task_store.finalize_report(report)
                        self.audit.log(
                            "task_completed",
                            task_id=task_id,
                            provider_id=cfg_entry.id,
                            details={"touched_files": disk_files, "outcome": outcome_label},
                        )
                        return report

                    if not result.succeeded and result.tool_round_limit_reached:
                        # Araç turu sınırında dosya kanıtı eksik/yarım ise görevi hemen FAILED_VERIFICATION
                        # ile öldürme; sır ihlali yoksa normal yeniden deneme / handoff akışına devret!
                        hygiene_checks = [
                            c for c in verification.checks if c.name == "workspace_secret_hygiene"
                        ]
                        secret_leaked = any(
                            (not c.passed) and "Olası sır içeren dosyalar" in c.detail
                            for c in hygiene_checks
                        )
                        self.audit.log(
                            "tool_round_limit_verification_rejected",
                            task_id=task_id,
                            provider_id=cfg_entry.id,
                            details={"summary": verification.summary, "secret_leaked": secret_leaked},
                        )
                        if not secret_leaked:
                            test_results.append(
                                {
                                    "provider_id": cfg_entry.id,
                                    "passed": False,
                                    "summary": verification.summary,
                                    "checks": verification.to_dict().get("checks", []),
                                }
                            )
                            # Alttaki normal RUNTIME_ERROR yeniden deneme / handoff bloğuna düş:
                        else:
                            result.succeeded = True  # Sır sızıntısında güvenli duruş için FAILED_VERIFICATION'a düş

                    if result.succeeded:
                        # Sağlayıcı başarılı dese bile test/doğrulama başarısızsa tamamlandı SAYILMAZ.
                        test_results.append(
                            {
                                "provider_id": cfg_entry.id,
                                "passed": False,
                                "summary": verification.summary,
                                "checks": verification.to_dict().get("checks", []),
                            }
                        )
                        provider_attempts.append(
                            {
                                "provider_id": cfg_entry.id,
                                "outcome": "verification_failed",
                                "error_category": ErrorCategory.VERIFICATION_ERROR.value,
                            }
                        )
                        disk_files, _ = snapshot_workspace_files(workspace_dir)
                        self.task_store.update_progress(
                            task_id,
                            status=TaskStatus.FAILED_VERIFICATION,
                            current_provider=cfg_entry.id,
                            handoff_count=handoff_count,
                            last_error_category=ErrorCategory.VERIFICATION_ERROR,
                            last_error_message=verification.summary,
                            clear_lease=True,
                        )
                        report = TaskResultReport(
                            task_id=task_id,
                            status=TaskStatus.FAILED_VERIFICATION,
                            goal=envelope.goal,
                            final_provider=cfg_entry.id,
                            provider_attempts=provider_attempts,
                            handoff_count=handoff_count,
                            completed_steps=completed_steps,
                            remaining_steps=remaining_steps,
                            touched_files=disk_files,
                            verification=verification,
                            failure_category=ErrorCategory.VERIFICATION_ERROR,
                            failure_reason=verification.summary,
                            created_at=envelope.created_at,
                        )
                        self.task_store.finalize_report(report)
                        self.audit.log(
                            "verification_failed",
                            task_id=task_id,
                            provider_id=cfg_entry.id,
                            details={"summary": verification.summary},
                        )
                        return report

                # Hata işleme ve sınıflandırma
                category = classify_error(
                    status_code=result.status_code,
                    message=result.error_message,
                    explicit_category=result.error_category,
                )
                last_error_category = category
                last_error_message = redact_text(result.error_message or f"{cfg_entry.id} hata verdi.")
                provider_attempts.append(
                    {
                        "provider_id": cfg_entry.id,
                        "outcome": "failed",
                        "error_category": category.value,
                    }
                )
                self.audit.log(
                    "provider_failed",
                    task_id=task_id,
                    provider_id=cfg_entry.id,
                    details={
                        "category": category.value,
                        "retry_index": retry_idx,
                        "reason": last_error_message,
                    },
                )

                if (
                    category == ErrorCategory.POLICY_BLOCK
                    and (result.error_message or "").startswith("PROTOKOL TAMAMLANAMADI:")
                ):
                    return self._halt_ai_memory_policy(
                        task_id,
                        envelope,
                        last_error_message,
                        attempt_count=None,
                        handoff_count=handoff_count,
                        provider_id=cfg_entry.id,
                        provider_attempts=provider_attempts,
                        completed_steps=completed_steps,
                        remaining_steps=remaining_steps,
                        workspace_dir=workspace_dir,
                    )

                if category == ErrorCategory.AUTH_ERROR:
                    self.circuit_breaker.record_failure(
                        cfg_entry.id,
                        category=ErrorCategory.AUTH_ERROR,
                        message=last_error_message,
                        cooldown_seconds=cfg_entry.cooldown_seconds,
                    )
                    if self.config.auth_error_policy == "safe_halt":
                        if handoff_count < self.config.max_handoffs_per_task:
                            handoff_count += 1
                            packet = build_handoff_packet(
                                envelope=envelope,
                                handoff_version=handoff_count,
                                previous_provider=cfg_entry.id,
                                failure_category=category,
                                failure_reason=last_error_message,
                                completed_steps=completed_steps,
                                remaining_steps=remaining_steps,
                                checkpoint=latest_cp,
                                workspace_dir=workspace_dir,
                                project_memory_snapshot=self.memory_store.get_snapshot(workspace_dir),
                                last_output_summary=last_output_summary,
                                test_results=test_results,
                            )
                            self.task_store.save_handoff(packet)
                        disk_files, _ = snapshot_workspace_files(workspace_dir)
                        self.task_store.update_progress(
                            task_id,
                            status=TaskStatus.HALTED_AUTH_REQUIRED,
                            current_provider=cfg_entry.id,
                            handoff_count=handoff_count,
                            last_error_category=ErrorCategory.AUTH_ERROR,
                            last_error_message=last_error_message,
                            clear_lease=True,
                        )
                        self.audit.log(
                            "auth_safe_halt",
                            task_id=task_id,
                            provider_id=cfg_entry.id,
                            details={"reason": last_error_message},
                        )
                        report = TaskResultReport(
                            task_id=task_id,
                            status=TaskStatus.HALTED_AUTH_REQUIRED,
                            goal=envelope.goal,
                            final_provider=cfg_entry.id,
                            provider_attempts=provider_attempts,
                            handoff_count=handoff_count,
                            completed_steps=completed_steps,
                            remaining_steps=remaining_steps,
                            touched_files=disk_files,
                            failure_category=ErrorCategory.AUTH_ERROR,
                            failure_reason=last_error_message,
                            created_at=envelope.created_at,
                        )
                        self.task_store.finalize_report(report)
                        return report

                if category == ErrorCategory.PAYMENT_REQUIRED:
                    self.circuit_breaker.record_failure(
                        cfg_entry.id,
                        category=ErrorCategory.PAYMENT_REQUIRED,
                        message=last_error_message,
                        cooldown_seconds=cfg_entry.cooldown_seconds,
                    )
                    if handoff_count < self.config.max_handoffs_per_task:
                        handoff_count += 1
                        packet = build_handoff_packet(
                            envelope=envelope,
                            handoff_version=handoff_count,
                            previous_provider=cfg_entry.id,
                            failure_category=category,
                            failure_reason=last_error_message,
                            completed_steps=completed_steps,
                            remaining_steps=remaining_steps,
                            checkpoint=latest_cp,
                            workspace_dir=workspace_dir,
                            project_memory_snapshot=self.memory_store.get_snapshot(workspace_dir),
                            last_output_summary=last_output_summary,
                            test_results=test_results,
                        )
                        self.task_store.save_handoff(packet)
                    disk_files, _ = snapshot_workspace_files(workspace_dir)
                    self.task_store.update_progress(
                        task_id,
                        status=TaskStatus.HALTED_PAYMENT_REQUIRED,
                        current_provider=cfg_entry.id,
                        handoff_count=handoff_count,
                        last_error_category=ErrorCategory.PAYMENT_REQUIRED,
                        last_error_message=last_error_message,
                        clear_lease=True,
                    )
                    self.audit.log(
                        "payment_safe_halt",
                        task_id=task_id,
                        provider_id=cfg_entry.id,
                        details={"reason": last_error_message},
                    )
                    report = TaskResultReport(
                        task_id=task_id,
                        status=TaskStatus.HALTED_PAYMENT_REQUIRED,
                        goal=envelope.goal,
                        final_provider=cfg_entry.id,
                        provider_attempts=provider_attempts,
                        handoff_count=handoff_count,
                        completed_steps=completed_steps,
                        remaining_steps=remaining_steps,
                        touched_files=disk_files,
                        failure_category=ErrorCategory.PAYMENT_REQUIRED,
                        failure_reason=last_error_message,
                        created_at=envelope.created_at,
                    )
                    self.task_store.finalize_report(report)
                    return report

                if category == ErrorCategory.QUOTA_ERROR:
                    self.circuit_breaker.record_failure(
                        cfg_entry.id,
                        category=category,
                        message=last_error_message,
                        cooldown_seconds=cfg_entry.cooldown_seconds,
                        retry_after_seconds=result.retry_after_seconds,
                    )
                    provider_failed_terminal = True
                    break

                if category == ErrorCategory.POLICY_BLOCK:
                    provider_failed_terminal = True
                    break

                # CONNECTION_ERROR veya RUNTIME_ERROR -> sınırlı backoff yeniden deneme
                if (
                    retry_idx < cfg_entry.max_retries
                    and budget.remaining > 0
                ):
                    delay = cfg_entry.backoff_seconds * (2**retry_idx)
                    if delay > 0:
                        self.sleep_fn(delay)
                    continue

                self.circuit_breaker.record_failure(
                    cfg_entry.id,
                    category=category,
                    message=last_error_message,
                    cooldown_seconds=cfg_entry.cooldown_seconds,
                    retry_after_seconds=result.retry_after_seconds,
                )
                provider_failed_terminal = True
                break

            if exhausted:
                break

            if provider_failed_terminal:
                candidate_handoff = build_handoff_packet(
                    envelope=envelope,
                    handoff_version=handoff_count + 1,
                    previous_provider=cfg_entry.id,
                    failure_category=last_error_category or ErrorCategory.RUNTIME_ERROR,
                    failure_reason=last_error_message or "Sağlayıcı başarısız oldu.",
                    completed_steps=completed_steps,
                    remaining_steps=remaining_steps,
                    checkpoint=latest_cp,
                    workspace_dir=workspace_dir,
                    project_memory_snapshot=self.memory_store.get_snapshot(workspace_dir),
                    last_output_summary=last_output_summary,
                    test_results=test_results,
                )
                saved, new_handoff_count = self.task_store.save_handoff_and_advance(
                    candidate_handoff,
                    max_handoffs=self.config.max_handoffs_per_task,
                    status=TaskStatus.PAUSED_HANDOFF,
                    current_provider=cfg_entry.id,
                    last_error_category=last_error_category,
                    last_error_message=last_error_message,
                )
                if not saved:
                    exhausted = True
                    break
                handoff_count = new_handoff_count
                current_handoff = candidate_handoff
                self.audit.log(
                    "handoff_created",
                    task_id=task_id,
                    provider_id=cfg_entry.id,
                    details={
                        "handoff_version": handoff_count,
                        "touched_files": current_handoff.touched_files,
                    },
                )

        # Uygun sağlayıcı kalmadı veya deneme/handoff limiti doldu
        final_status = (
            TaskStatus.FAILED_EXHAUSTED if exhausted else TaskStatus.FAILED_NO_PROVIDER
        )
        final_reason = last_error_message or "Kullanılabilir uygun sağlayıcı kalmadı."
        disk_files, _ = snapshot_workspace_files(workspace_dir)
        self.task_store.update_progress(
            task_id,
            status=final_status,
            handoff_count=handoff_count,
            last_error_category=last_error_category,
            last_error_message=final_reason,
            clear_lease=True,
        )
        report = TaskResultReport(
            task_id=task_id,
            status=final_status,
            goal=envelope.goal,
            final_provider=None,
            provider_attempts=provider_attempts,
            handoff_count=handoff_count,
            completed_steps=completed_steps,
            remaining_steps=remaining_steps,
            touched_files=disk_files,
            failure_category=last_error_category,
            failure_reason=final_reason,
            created_at=envelope.created_at,
        )
        self.task_store.finalize_report(report)
        self.audit.log(
            "task_failed",
            task_id=task_id,
            details={"status": final_status.value, "reason": final_reason},
        )
        return report

    def _safe_execute(
        self,
        adapter: Any,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
        *,
        budget: AttemptBudget | None = None,
    ) -> ProviderExecutionResult:
        try:
            source = self._resolve_ai_memory_source()
            if source is not None:
                try:
                    envelope = prepare_provider_envelope(source, envelope)
                except (OSError, ValueError) as exc:
                    return ProviderExecutionResult(
                        succeeded=False,
                        error_category=ErrorCategory.POLICY_BLOCK,
                        error_message="PROTOKOL TAMAMLANAMADI: " + redact_text(str(exc)),
                    )
            sig = inspect.signature(adapter.execute)
            extra_kwargs: dict[str, Any] = {}
            if "budget" in sig.parameters:
                extra_kwargs["budget"] = budget
            if "tool_gateway" in sig.parameters:
                try:
                    extra_kwargs["tool_gateway"] = self._build_trusted_tool_gateway(
                        envelope, adapter, workspace_dir
                    )
                except Exception as exc:  # noqa: BLE001 — fail-closed
                    return ProviderExecutionResult(
                        succeeded=False,
                        error_category=ErrorCategory.POLICY_BLOCK,
                        error_message="ToolGateway oluşturulamadı (fail-closed): " + redact_text(str(exc)),
                    )
            if "budget" not in sig.parameters and budget is not None:
                budget.reserve(
                    AttemptKind.MODEL_REQUEST,
                    provider_id=getattr(adapter, "provider_id", None),
                    detail="legacy_adapter_execute",
                )
            return adapter.execute(envelope, handoff, workspace_dir, **extra_kwargs)
        except (BudgetExhaustedError, LeaseLostError):
            raise
        except Exception as exc:  # noqa: BLE001
            return ProviderExecutionResult(
                succeeded=False,
                error_category=classify_error(message=str(exc)),
                error_message=redact_text(str(exc)),
            )

    def _run_intelligence_precheck(
        self,
        task_id: str,
        row: dict[str, Any],
        envelope: TaskEnvelope,
        *,
        user_confirmed: bool = False,
        working_memory: Any = None,
        project_memory: Any = None,
        episodic_memory: Any = None,
        knowledge_store: Any = None,
        ai_memory_reader: Any = None,
        extra_evidence: tuple[Any, ...] = (),
        strict_clarify: bool = False,
    ) -> tuple[dict[str, Any], TaskResultReport | None]:
        """Zorunlu Intelligence Layer yürütme öncesi kontrolü (fail-closed)."""
        from duru.intelligence.result_evaluator import ExecutionResultInput
        from duru.intelligence.task_classifier import RiskDecision

        try:
            classifier = get_factory("task_classifier")()
            assembler = get_factory("context_assembler")(
                working_memory=working_memory,
                project_memory=project_memory,
                episodic_memory=episodic_memory,
                knowledge_store=knowledge_store,
                ai_memory_reader=ai_memory_reader,
            )
            planner = get_factory("execution_planner")()
            evaluator = get_factory("result_evaluator")(planner)

            plan_created_epoch = self.clock()
            analysis = classifier.analyze(envelope)
            context = assembler.assemble(envelope, analysis)
            plan = planner.build_plan(envelope, analysis, context)
            trusted_plan_hash = plan.plan_hash
        except Exception as exc:  # noqa: BLE001 — fail-closed
            reason = f"Intelligence Layer ön kontrol hatası (fail-closed): {redact_text(str(exc))}"
            self.audit.log("intelligence_fail_closed", task_id=task_id, details={"reason": reason})
            halt_report = self._halt_ai_memory_policy(
                task_id,
                envelope,
                reason,
                attempt_count=int(row["attempt_count"]),
                handoff_count=int(row["handoff_count"]),
            )
            self._intelligence_artifacts[task_id] = {
                "analysis": None,
                "context": None,
                "plan": None,
                "trusted_plan_hash": None,
                "evaluation": None,
                "executed": False,
                "fail_closed_reason": reason,
            }
            return {}, halt_report

        # Gerçek yürütme öncesi yetki, belirsizlik ve güvenlik kapısı
        # DENIED, SAFE_HALT, POLICY_CHECK ve onaysız NEEDS_APPROVAL hiçbir yoldan atlanamaz.
        _VAGUE_GOALS = frozenset({"düzelt", "düzelt.", "yap", "yap.", "fix", "fix.", "güncelle", "güncelle."})
        strict_clarify_flag = bool(
            strict_clarify
            or envelope.metadata.get("_strict_intelligence_gate", False)
            or envelope.goal.strip().lower() in _VAGUE_GOALS
        )
        hard_blocked = {RiskDecision.DENIED, RiskDecision.SAFE_HALT, RiskDecision.POLICY_CHECK}
        can_execute = plan.execution_allowed and (plan.decision not in hard_blocked)
        if plan.decision == RiskDecision.CLARIFY_REQUIRED:
            if strict_clarify_flag:
                can_execute = False
            else:
                # Geriye dönük kısa test hedefleri için yalnızca güvenlik dışı CLARIFY_REQUIRED geçişi
                can_execute = not analysis.denial_reasons and not analysis.prompt_injection_detected
        if plan.decision == RiskDecision.NEEDS_APPROVAL and not user_confirmed:
            can_execute = False

        state = {
            "analysis": analysis,
            "context": context,
            "plan": plan,
            "trusted_plan_hash": trusted_plan_hash,
            "planner": planner,
            "evaluator": evaluator,
            "plan_created_epoch": plan_created_epoch,
            "evaluation": None,
            "executed": can_execute,
        }
        self._intelligence_artifacts[task_id] = state

        if not can_execute:
            reason = f"Intelligence Layer güvenlik/belirsizlik kapısı tarafından engellendi: {plan.decision.value}"
            halted_input = ExecutionResultInput(
                task_id=envelope.task_id,
                workspace_key=plan.workspace_key,
                project_id=plan.project_id,
                plan_id=plan.plan_id,
                provider_id="none",
                provider_reported_success=False,
                provider_output_summary=reason,
                completed_step_ids=(),
                step_execution_order=(),
                evidence_items=tuple(extra_evidence),
                user_confirmed=user_confirmed,
                plan_created_epoch=plan_created_epoch,
                attempts_used=0,
                handoffs_used=0,
            )
            state["evaluation"] = evaluator.evaluate(
                envelope, analysis, plan, halted_input, trusted_plan_hash=trusted_plan_hash
            )
            self.audit.log(
                "intelligence_gate_blocked",
                task_id=task_id,
                details={"decision": plan.decision.value, "status": state["evaluation"].status.value},
            )
            halt_report = self._halt_ai_memory_policy(
                task_id,
                envelope,
                reason,
                attempt_count=int(row["attempt_count"]),
                handoff_count=int(row["handoff_count"]),
            )
            return state, halt_report

        return state, None

    def _run_intelligence_post_eval(
        self,
        task_id: str,
        envelope: TaskEnvelope,
        task_report: TaskResultReport,
        state: dict[str, Any],
        *,
        user_confirmed: bool = False,
        extra_evidence: tuple[Any, ...] = (),
    ) -> Any:
        """Yürütme sonrası zorunlu ResultEvaluator değerlendirmesini çalıştırır."""
        from duru.intelligence.result_evaluator import (
            EvidenceItem,
            EvidenceTrustLevel,
            EvidenceType,
            ExecutionResultInput,
        )

        analysis = state["analysis"]
        plan = state["plan"]
        evaluator = state["evaluator"]
        trusted_plan_hash = state["trusted_plan_hash"]
        step_ids = tuple(s.step_id for s in plan.steps)
        succeeded = task_report.status == TaskStatus.COMPLETED

        derived_evidence: list[Any] = list(extra_evidence)
        if not derived_evidence and task_report.verification is not None:
            for idx, _ in enumerate(envelope.acceptance_criteria or plan.acceptance_criteria):
                derived_evidence.append(
                    EvidenceItem(
                        evidence_id=f"runtime-vr-{idx + 1}",
                        evidence_type=EvidenceType.FILE_CONTENT,
                        task_id=envelope.task_id,
                        workspace_key=plan.workspace_key,
                        source="verification_runner",
                        trust_level=EvidenceTrustLevel.INDEPENDENT_VERIFIED,
                        passed=bool(task_report.verification.passed),
                        summary=task_report.verification.summary,
                        criterion_id=f"AC-{idx + 1}",
                        content_verified=bool(task_report.verification.passed),
                        timestamp_epoch=self.clock(),
                    )
                )

        result_input = ExecutionResultInput(
            task_id=envelope.task_id,
            workspace_key=plan.workspace_key,
            project_id=plan.project_id,
            plan_id=plan.plan_id,
            provider_id=task_report.final_provider or "none",
            provider_reported_success=succeeded,
            provider_output_summary=task_report.failure_reason or "Task Engine yürütmesi tamamlandı.",
            completed_step_ids=step_ids if succeeded else (),
            step_execution_order=step_ids if succeeded else (),
            changed_files=tuple(task_report.touched_files),
            expected_files=tuple(envelope.metadata.get("expected_files", ())),
            evidence_items=tuple(derived_evidence),
            verification_summary=task_report.verification,
            user_confirmed=user_confirmed,
            plan_created_epoch=state["plan_created_epoch"],
            attempts_used=len(task_report.provider_attempts),
            handoffs_used=task_report.handoff_count,
        )
        evaluation = evaluator.evaluate(
            envelope, analysis, plan, result_input, trusted_plan_hash=trusted_plan_hash
        )
        state["evaluation"] = evaluation
        self.audit.log(
            "intelligence_evaluated",
            task_id=task_id,
            details={"evaluation_status": evaluation.status.value, "is_full_success": evaluation.is_full_success},
        )
        return evaluation

    def execute_with_intelligence(
        self,
        envelope: TaskEnvelope,
        *,
        working_memory: Any = None,
        project_memory: Any = None,
        episodic_memory: Any = None,
        knowledge_store: Any = None,
        ai_memory_reader: Any = None,
        user_confirmed: bool = False,
        extra_evidence: tuple[Any, ...] = (),
    ) -> dict[str, Any]:
        """Tek akışta `submit_task` + `run_task` üzerinden Intelligence Layer yürütmesi.

        Aynı kontrol veya sağlayıcı çağrısını iki kez çalıştırmaz; tüm ön kontrol ve
        sonuç değerlendirme `run_task()` içinde tek seferde yürütülür.
        """
        task_id = self.submit_task(envelope)
        self._pending_intel_options[task_id] = {
            "working_memory": working_memory,
            "project_memory": project_memory,
            "episodic_memory": episodic_memory,
            "knowledge_store": knowledge_store,
            "ai_memory_reader": ai_memory_reader,
            "user_confirmed": user_confirmed,
            "extra_evidence": extra_evidence,
            "strict_clarify": True,
        }
        task_report = self.run_task(task_id)
        artifacts = self._intelligence_artifacts.get(task_id, {})
        executed = bool(artifacts.get("executed", False))
        return {
            "analysis": artifacts.get("analysis"),
            "context": artifacts.get("context"),
            "plan": artifacts.get("plan"),
            "task_report": task_report if executed else None,
            "evaluation": artifacts.get("evaluation"),
            "executed": executed,
        }
