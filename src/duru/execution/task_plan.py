"""Persistent, deterministic task plans. The scheduler makes no model calls."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from duru.core.errors import ErrorCategory, WorkspaceBoundaryError, WorkspaceLockConflictError
from duru.data.lock_manager import validate_workspace_subpath
from duru.core.models import (
    TERMINAL_STATUSES, TaskEnvelope, TaskResultReport, TaskStatus,
    VerificationCheckResult, utc_now_iso,
)


def _artifacts(value, workspace):
    if not isinstance(value, dict) or not value:
        raise ValueError("Her alt görev için beklenen dosyalar ve SHA-256 değerleri gerekli.")
    artifacts = {}
    for path, digest in value.items():
        if not isinstance(path, str) or not path or ":" in path or PureWindowsPath(path).anchor:
            raise ValueError("Beklenen dosya yolu göreli olmalı.")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
            raise ValueError("Beklenen dosyanın SHA-256 değeri geçersiz.")
        target = validate_workspace_subpath(workspace, path)
        relative = target.relative_to(workspace.resolve()).as_posix()
        if relative == "." or relative.casefold() in {key.casefold() for key in artifacts}:
            raise ValueError("Beklenen dosya yolu geçersiz veya yinelenmiş.")
        artifacts[relative] = digest.lower()
    return artifacts


def artifact_check(workspace: Path, artifacts: dict[str, str]) -> VerificationCheckResult:
    wrong = []
    for name, expected in artifacts.items():
        try:
            path = validate_workspace_subpath(workspace, name)
            if not path.is_file():
                wrong.append(name)
                continue
            with path.open("rb") as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != expected:
                wrong.append(name)
        except (OSError, WorkspaceBoundaryError, ValueError):
            wrong.append(name)
    return VerificationCheckResult(
        "expected_artifact_sha256", not wrong,
        "Dosya içerikleri doğrulandı." if not wrong else "Eksik veya yanlış içerikli dosyalar: " + ", ".join(wrong),
    )


def compile_steps(parent: TaskEnvelope, specification: object):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,100}", parent.task_id):
        raise ValueError("Ana görev kimliği geçersiz.")
    if not isinstance(specification, list) or not 1 <= len(specification) <= 100:
        raise ValueError("Plan 1–100 alt görev içermeli.")
    workspace = Path(parent.workspace_path)
    tasks = {}
    owners = set()
    for ordinal, step in enumerate(specification, 1):
        if not isinstance(step, dict):
            raise ValueError("Alt görev bir nesne olmalı.")
        key = step.get("key")
        dependencies = step.get("depends_on", [])
        criteria = step.get("acceptance_criteria")
        checks = step.get("checks", [])
        if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", key) or key in tasks:
            raise ValueError("Alt görev anahtarı geçersiz veya yinelenmiş.")
        if not isinstance(dependencies, list) or not all(isinstance(dep, str) for dep in dependencies):
            raise ValueError("Bağımlılıklar alt görev anahtarları olmalı.")
        if not isinstance(criteria, list) or not criteria or not all(isinstance(item, str) and item.strip() for item in criteria):
            raise ValueError("Her alt görev için kabul kriterleri gerekli.")
        if not isinstance(checks, list) or not all(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", name) for name in checks):
            raise ValueError("Doğrulama kontrolleri kayıtlı kontrol adları olmalı.")
        if not isinstance(step.get("goal"), str) or not step["goal"].strip():
            raise ValueError("Her alt görev için hedef gerekli.")
        artifacts = _artifacts(step.get("artifacts"), workspace)
        normalized = {path.casefold() for path in artifacts}
        if normalized & owners:
            raise ValueError("Bir çıktı dosyasının yalnızca bir alt görevi olabilir.")
        owners.update(normalized)
        child = TaskEnvelope.from_dict({
            "task_id": f"{parent.task_id}-step-{ordinal:03}",
            "title": step.get("title") or key,
            "goal": step["goal"],
            "workspace_path": parent.workspace_path,
            "acceptance_criteria": criteria,
            "allow_paid": False,
            "metadata": {
                "parent_task_id": parent.task_id,
                "expected_files": list(artifacts),
                "expected_artifact_sha256": artifacts,
                "verification_checks": list(dict.fromkeys(checks)),
            },
        })
        tasks[key] = (child, list(dict.fromkeys(dependencies)))
    if any(dep not in tasks for _, dependencies in tasks.values() for dep in dependencies):
        raise ValueError("Plan bilinmeyen alt göreve bağımlı.")
    ordered = []
    emitted = set()
    while len(ordered) < len(tasks):
        ready = [key for key, (_, deps) in tasks.items() if key not in emitted and emitted.issuperset(deps)]
        if not ready:
            raise ValueError("Döngüsel alt görev bağımlılığı.")
        for key in ready:
            child, deps = tasks[key]
            dependency_ids = [tasks[dep][0].task_id for dep in deps]
            child.metadata["depends_on"] = dependency_ids
            ordered.append((child, dependency_ids))
        emitted.update(ready)
    return ordered


class TaskPlans:
    def __init__(self, orchestrator):
        self.orchestrator = orchestrator
        self.store = orchestrator.task_store

    def overview(self, parent_id):
        children = self.store.plan_children(parent_id)
        if not children:
            return None
        parent = self.store.get_task_row(parent_id)
        parent_report = self.store.get_report(parent_id) or {}
        started = []
        results = []
        for row in children:
            child_id = row["task_id"]
            steps = self.store.task_events(child_id, "provider_attempt_started")
            first = steps[0]["created_at"] if steps else None
            if first:
                started.append(first)
            report = self.store.get_report(child_id) or {}
            handoffs = self.store.get_handoff_history(child_id)
            checkpoint = self.store.get_latest_checkpoint(child_id)
            end = report.get("finished_at") or (row["updated_at"] if row["status"] in TERMINAL_STATUSES else None)
            envelope = json.loads(row["envelope_json"])
            results.append({
                "task_id": child_id, "parent_task_id": parent_id, "title": envelope["title"],
                "depends_on": json.loads(row["dependencies"]),
                "expected_files": envelope["metadata"]["expected_files"],
                "acceptance_criteria": envelope["acceptance_criteria"],
                "status": row["status"], "provider": row["current_provider"],
                "active_provider": row["current_provider"] if row["status"] == TaskStatus.RUNNING else None,
                "previous_providers": list(dict.fromkeys([h["previous_provider"] for h in handoffs])),
                "handoffs": [{"provider": h["previous_provider"], "reason": h["failure_reason"],
                              "category": h["failure_category"]} for h in handoffs],
                "elapsed_seconds": _elapsed(first, end),
                "retries": sum(json.loads(event["payload_json"]).get("retry_index", 0) > 0 for event in steps),
                "verification": report.get("verification"),
                "checkpoint": {"step_index": checkpoint.step_index, "provider_id": checkpoint.provider_id} if checkpoint else None,
            })
        return {
            "task_id": parent_id, "title": json.loads(parent["envelope_json"])["title"],
            "status": parent["status"], "children": results,
            "completed": sum(child["status"] == TaskStatus.COMPLETED for child in results),
            "elapsed_seconds": _elapsed(min(started) if started else None, parent_report.get("finished_at")),
            "verification": parent_report.get("verification"),
        }

    def advance(self):
        with self.store.db.connect() as conn:
            parents = conn.execute(
                "SELECT DISTINCT p.parent_id FROM task_plan_steps p JOIN tasks t ON t.task_id=p.parent_id WHERE t.status='PENDING'"
            ).fetchall()
        for parent in parents:
            parent_id = parent["parent_id"]
            if self._queue_next(parent_id):
                self._finalize(parent_id)

    def _queue_next(self, parent_id):
        with self.store.db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                """SELECT p.child_id, p.dependencies, t.status
                   FROM task_plan_steps p JOIN tasks t ON t.task_id=p.child_id
                   JOIN tasks parent ON parent.task_id=p.parent_id
                   WHERE p.parent_id=? AND parent.status='PENDING' ORDER BY p.position""",
                (parent_id,),
            ).fetchall()
            states = {row["child_id"]: row["status"] for row in rows}
            terminal = TERMINAL_STATUSES | {TaskStatus.PENDING}
            if not rows or any(state not in terminal for state in states.values()):
                conn.commit()
                return False
            failed = any(state in TERMINAL_STATUSES and state != TaskStatus.COMPLETED for state in states.values())
            if not failed:
                for row in rows:
                    if row["status"] == TaskStatus.PENDING and all(
                        states[dep] == TaskStatus.COMPLETED for dep in json.loads(row["dependencies"])
                    ):
                        conn.execute("UPDATE tasks SET status='QUEUED', updated_at=? WHERE task_id=?", (utc_now_iso(), row["child_id"]))
                        conn.commit()
                        return False
            conn.commit()
            return failed or all(state == TaskStatus.COMPLETED for state in states.values())

    def _finalize(self, parent_id):
        orch = self.orchestrator
        parent = self.store.get_envelope(parent_id)
        workspace = Path(parent.workspace_path)
        try:
            orch.lock_manager.acquire(workspace, task_id=parent_id, worker_id=orch.worker_id,
                                      ttl_seconds=orch.config.lease_ttl_seconds)
        except WorkspaceLockConflictError:
            return
        try:
            children = self.store.plan_children(parent_id)
            reports = [(row, self.store.get_report(row["task_id"])) for row in children]
            all_passed = all(
                row["status"] == TaskStatus.COMPLETED and report and (report.get("verification") or {}).get("passed")
                for row, report in reports
            )
            parent.metadata["expected_artifact_sha256"] = {
                name: digest
                for row in children
                for name, digest in json.loads(row["envelope_json"])["metadata"]["expected_artifact_sha256"].items()
            }
            verification = orch.verifier.verify(parent, workspace, provider_reported_success=bool(all_passed))
            status = TaskStatus.COMPLETED if verification.passed else TaskStatus.FAILED_VERIFICATION
            if not all_passed:
                for error in (TaskStatus.HALTED_AUTH_REQUIRED, TaskStatus.HALTED_PAYMENT_REQUIRED, TaskStatus.FAILED_POLICY):
                    if any(row["status"] == error for row, _ in reports):
                        status = error
                        break
            report = TaskResultReport(
                task_id=parent_id, status=status, goal=parent.goal, final_provider=None,
                completed_steps=[row["task_id"] for row, _ in reports if row["status"] == TaskStatus.COMPLETED],
                remaining_steps=[row["task_id"] for row, _ in reports if row["status"] != TaskStatus.COMPLETED],
                verification=verification, created_at=parent.created_at,
                failure_category=ErrorCategory.VERIFICATION_ERROR if status == TaskStatus.FAILED_VERIFICATION else None,
                failure_reason=None if verification.passed else verification.summary,
            )
            if self.store.finish_plan(report):
                orch.audit.log("task_plan_finished", task_id=parent_id, details={"status": status.value})
        finally:
            orch.lock_manager.release(workspace, task_id=parent_id, worker_id=orch.worker_id)


def _elapsed(start, end):
    if start is None:
        return None
    stopped = datetime.fromisoformat(end) if end else datetime.now(timezone.utc)
    return max(0, int((stopped - datetime.fromisoformat(start)).total_seconds()))
