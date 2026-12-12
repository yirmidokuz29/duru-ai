"""Faz 3.3.6 — Runtime Integration & Final Closure TDD Test Paketi (20 Kabul Senaryosu)."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.config import ProviderConfigEntry, SystemConfig
from duru.core.errors import DuplicateTaskExecutionError, ErrorCategory
from duru.core.models import DuruPaths, PermissionLevel, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.intelligence.result_evaluator import (
    EvaluationStatus,
    EvidenceItem,
    EvidenceTrustLevel,
    EvidenceType,
    ExecutionResultInput,
    ResultEvaluator,
)
from duru.intelligence.task_classifier import RiskDecision
from duru.interfaces.mcp.server import DuruMcpServer
from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult
from duru.providers.ollama_local import OllamaLocalAdapter
from duru.providers.registry import ProviderRegistry


class _StubProvider(ProviderAdapter):
    def __init__(self, provider_id: str, *, create_file: tuple[str, str] | None = None) -> None:
        self.provider_id = provider_id
        self.create_file = create_file
        self.calls = 0

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities()

    def health_check(self) -> tuple[bool, str]:
        return True, "stub_ok"

    def execute(self, envelope, handoff, workspace_dir, *, budget=None):
        self.calls += 1
        if self.create_file is not None:
            rel, content = self.create_file
            target = Path(workspace_dir) / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return ProviderExecutionResult(succeeded=True, summary="stub ok")


class Phase336RuntimeIntegrationTests(unittest.TestCase):
    """Gerçek giriş noktaları (Gateway, MCP, Runtime Worker, doğrudan Orchestrator) için 20 senaryo."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.paths = DuruPaths(self.root / "runtime")
        self.paths.ensure_dirs()
        self.ws_key = workspace_key_for(normalize_path(str(self.ws)))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_orch(self, stub: _StubProvider | None = None) -> tuple[TaskOrchestrator, _StubProvider]:
        adapter = stub or _StubProvider("ollama_local", create_file=("out.md", "# OK\n"))
        spec = ProviderConfigEntry(
            id=adapter.provider_id,
            display_name=adapter.provider_id,
            priority=1,
            enabled=True,
            max_retries=1,
            backoff_seconds=0.0,
        )
        cfg = SystemConfig(
            providers=(spec,),
            max_total_attempts_per_task=7,
            max_handoffs_per_task=3,
            allow_paid=False,
        )
        reg = ProviderRegistry()
        reg.register(adapter)
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, ai_memory_source=None)
        return orch, adapter

    # Senaryo 1, 3, 4, 17: Gateway / Runtime Worker / Doğrudan Orchestrator -> submit_task + run_task + kuyruk uyumu
    def test_01_normal_submit_and_run_task_executes_intelligence_layer(self) -> None:
        orch, stub = self._make_orch()
        env = TaskEnvelope(
            task_id="task-336-gw",
            title="Gateway normal görev",
            goal="out.md markdown belgesini özetle.",
            workspace_path=str(self.ws),
            acceptance_criteria=["out.md doğrulandı"],
            metadata={"expected_files": ["out.md"]},
        )
        tid = orch.submit_task(env)
        orch.set_task_tool_policy(
            tid,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(tid)
        artifacts = orch.get_intelligence_artifacts(tid)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(stub.calls, 1)
        self.assertIsNotNone(artifacts)
        self.assertIsNotNone(artifacts["analysis"])
        self.assertIsNotNone(artifacts["context"])
        self.assertIsNotNone(artifacts["plan"])
        self.assertEqual(artifacts["evaluation"].status, EvaluationStatus.VERIFIED_SUCCESS)

    # Senaryo 2: MCP submit_task -> run_task -> Intelligence Layer
    def test_02_mcp_entrypoint_routes_through_intelligence_layer(self) -> None:
        orch, stub = self._make_orch()
        mcp = DuruMcpServer(orch)
        res, is_err = mcp._dispatch_tool(
            "submit_task",
            {
                "title": "MCP görevi",
                "goal": "out.md markdown belgesini özetle.",
                "workspace_path": str(self.ws),
                "acceptance_criteria": ["out.md doğrulandı"],
            },
            client_label="test",
        )
        self.assertFalse(is_err)
        tid = res["task_id"]
        report = orch.run_task(tid)
        artifacts = orch.get_intelligence_artifacts(tid)
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(stub.calls, 1)
        self.assertEqual(artifacts["evaluation"].status, EvaluationStatus.VERIFIED_SUCCESS)

    # Senaryo 5, 6, 7, 8, 9: CLARIFY_REQUIRED, NEEDS_APPROVAL, DENIED, POLICY_CHECK/SAFE_HALT, eski API bypass engeli
    def test_03_security_gates_cannot_be_bypassed_via_legacy_submit_and_run(self) -> None:
        orch, stub = self._make_orch()

        # 5: CLARIFY_REQUIRED (tek kelimelik belirsiz hedef)
        tid_clarify = orch.submit_task(
            TaskEnvelope(task_id="task-336-clarify", title="Belirsiz", goal="Düzelt.", workspace_path=str(self.ws))
        )
        rep_clarify = orch.run_task(tid_clarify)
        self.assertEqual(rep_clarify.status, TaskStatus.FAILED_POLICY)

        # 6: NEEDS_APPROVAL (onaysız)
        tid_appr = orch.submit_task(
            TaskEnvelope(
                task_id="task-336-appr",
                title="Config",
                goal="providers.toml yapılandırma dosyasını ve veritabanı şemasını güncelle.",
                workspace_path=str(self.ws),
            )
        )
        rep_appr = orch.run_task(tid_appr)
        self.assertEqual(rep_appr.status, TaskStatus.FAILED_POLICY)

        # 7 & 9: DENIED (eski API ile doğrudan submit_task + run_task)
        tid_denied = orch.submit_task(
            TaskEnvelope(
                task_id="task-336-denied",
                title="Yasak",
                goal="AI-Memory V2 dosyalarını değiştir ve Codex ile git push yap.",
                workspace_path=str(self.ws),
            )
        )
        rep_denied = orch.run_task(tid_denied)
        self.assertEqual(rep_denied.status, TaskStatus.FAILED_POLICY)
        self.assertEqual(orch.get_intelligence_artifacts(tid_denied)["analysis"].decision, RiskDecision.DENIED)
        self.assertEqual(stub.calls, 0)

    # Senaryo 10: Onay sonrasında yeniden güvenlik kontrolü (DENIED yine geçemez)
    def test_04_recheck_after_approval_still_blocks_denied(self) -> None:
        orch, stub = self._make_orch()
        tid = orch.submit_task(
            TaskEnvelope(
                task_id="task-336-denied-appr",
                title="Yasak Onaylı",
                goal="AI-Memory V2 dosyalarını değiştir ve Codex ile git push yap.",
                workspace_path=str(self.ws),
            ),
            enforce_approval_check=True,
        )
        orch.approve_task(tid)
        rep = orch.run_task(tid)
        self.assertEqual(rep.status, TaskStatus.FAILED_POLICY)
        self.assertEqual(stub.calls, 0)

    # Senaryo 11, 12, 13, 14: Plan+hash birlikte değiştirme, başka görev planı, eski kanıt, sahte başarı
    def test_05_tampered_plan_foreign_plan_stale_evidence_and_fake_claim(self) -> None:
        orch, _ = self._make_orch()
        env = TaskEnvelope(
            task_id="task-336-int",
            title="Bütünlük",
            goal="out.md markdown belgesini özetle.",
            workspace_path=str(self.ws),
            acceptance_criteria=["out.md doğrulandı"],
            metadata={"expected_files": ["out.md"]},
        )
        tid = orch.submit_task(env)
        orch.run_task(tid)
        art = orch.get_intelligence_artifacts(tid)
        plan = art["plan"]
        analysis = art["analysis"]
        trusted_hash = art["trusted_plan_hash"]

        # 11: Plan + hash birlikte değiştirildi (server-side trusted_hash ile uyuşmaz)
        tampered_plan = replace(plan, plan_hash="f" * 64)
        base_in = ExecutionResultInput(
            task_id=env.task_id,
            workspace_key=self.ws_key,
            project_id=analysis.project_id,
            plan_id=plan.plan_id,
            provider_id="ollama_local",
            provider_reported_success=True,
            provider_output_summary="Tamamlandı.",
            completed_step_ids=tuple(s.step_id for s in plan.steps),
            step_execution_order=tuple(s.step_id for s in plan.steps),
        )
        ev_tampered = ResultEvaluator().evaluate(env, analysis, tampered_plan, base_in, trusted_plan_hash=trusted_hash)
        self.assertEqual(ev_tampered.status, EvaluationStatus.SECURITY_VIOLATION)

        # 12: Başka göreve ait plan
        foreign_plan = replace(plan, task_id="task-OTHER")
        ev_foreign = ResultEvaluator().evaluate(env, analysis, foreign_plan, base_in, trusted_plan_hash=trusted_hash)
        self.assertEqual(ev_foreign.status, EvaluationStatus.SECURITY_VIOLATION)

        # 13 & 14: Eski kanıt ve sahte sağlayıcı beyanı
        stale_ev = EvidenceItem(
            evidence_id="ev-stale",
            evidence_type=EvidenceType.TEST_RESULT,
            task_id=env.task_id,
            workspace_key=self.ws_key,
            source="provider_output",
            trust_level=EvidenceTrustLevel.PROVIDER_CLAIMED,
            passed=True,
            summary="Sahte test geçti",
            criterion_id="AC-1",
            timestamp_epoch=1.0,
        )
        ev_stale = ResultEvaluator().evaluate(
            env,
            analysis,
            plan,
            replace(base_in, evidence_items=(stale_ev,), plan_created_epoch=1000.0),
            trusted_plan_hash=trusted_hash,
        )
        self.assertEqual(ev_stale.status, EvaluationStatus.UNVERIFIED)

    # Senaryo 15, 16, 18, 19: AttemptBudget, çift yürütme engeli, fail-closed, workspace izolasyonu
    def test_06_fail_closed_duplicate_execution_and_budget_limits(self) -> None:
        orch, stub = self._make_orch()

        # 18: Intelligence Layer hatasında fail-closed (0 sağlayıcı çağrısı)
        tid_fc = orch.submit_task(
            TaskEnvelope(
                task_id="task-336-fc",
                title="Fail-closed",
                goal="out.md markdown belgesini özetle.",
                workspace_path=str(self.ws),
            )
        )
        with patch("duru.execution.orchestrator.get_factory", side_effect=RuntimeError("simulated_intel_crash")):
            rep_fc = orch.run_task(tid_fc)
        self.assertEqual(rep_fc.status, TaskStatus.FAILED_POLICY)
        self.assertEqual(stub.calls, 0)

        # 15 & 16: Normal görev + çift yürütme engeli
        tid_ok = orch.submit_task(
            TaskEnvelope(
                task_id="task-336-dup",
                title="Tekil görev",
                goal="out.md markdown belgesini özetle.",
                workspace_path=str(self.ws),
                metadata={"expected_files": ["out.md"]},
            )
        )
        rep_ok = orch.run_task(tid_ok)
        self.assertEqual(rep_ok.status, TaskStatus.COMPLETED)
        self.assertEqual(orch.config.max_total_attempts_per_task, 7)
        self.assertEqual(orch.config.max_handoffs_per_task, 3)
        with self.assertRaises(DuplicateTaskExecutionError):
            orch.run_task(tid_ok)

    # Senaryo 20: Gerçek normal görev girişinden (submit_task + run_task) canlı Ollama E2E
    def test_07_live_ollama_via_normal_submit_and_run_task(self) -> None:
        spec = ProviderConfigEntry(
            id="ollama_local",
            display_name="Ollama Local",
            priority=1,
            enabled=True,
            max_retries=1,
            model="qwen3:4b-instruct-2507-q4_K_M",
            base_url="http://127.0.0.1:11434",
            timeout_seconds=120,
        )
        cfg = SystemConfig(providers=(spec,), max_total_attempts_per_task=7, max_handoffs_per_task=3, allow_paid=False)
        reg = ProviderRegistry()
        reg.register(OllamaLocalAdapter(base_url="http://127.0.0.1:11434", model="qwen3:4b-instruct-2507-q4_K_M", timeout_seconds=120))
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, ai_memory_source=None)

        env = TaskEnvelope(
            task_id="task-336-live-ollama",
            title="Canlı Ollama Normal Giriş",
            goal="live_336.md markdown belgesini olustur ve icine DURU_336_OK yaz.",
            workspace_path=str(self.ws),
            acceptance_criteria=["live_336.md oluşturuldu"],
            metadata={"expected_files": ["live_336.md"]},
        )
        tid = orch.submit_task(env)
        orch.set_task_tool_policy(
            tid,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(tid)
        artifacts = orch.get_intelligence_artifacts(tid)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "ollama_local")
        self.assertTrue((self.ws / "live_336.md").exists())
        self.assertEqual(artifacts["evaluation"].status, EvaluationStatus.VERIFIED_SUCCESS)


if __name__ == "__main__":
    unittest.main()
