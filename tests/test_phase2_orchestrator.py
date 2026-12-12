"""Faz 2 çekirdek orkestratör ve sahte sağlayıcı test senaryoları."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from duru.core.config import ProviderConfigEntry, SystemConfig
from duru.core.errors import DuplicateTaskExecutionError, ErrorCategory
from duru.core.models import (
    CheckpointRecord,
    DuruPaths,
    TaskEnvelope,
    TaskStatus,
    VerificationCheckResult,
)
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.verifier import VerificationRunner
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.registry import ProviderRegistry


class FakeClock:
    """Testlerde bekleme olmadan deterministik zaman ilerletme saati."""

    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _default_test_config(
    *,
    max_retries_p2: int = 1,
    max_total_attempts: int = 7,
) -> SystemConfig:
    return SystemConfig(
        dashboard_host="127.0.0.1",
        dashboard_port=8765,
        allow_paid=False,
        auth_error_policy="safe_halt",
        max_total_attempts_per_task=max_total_attempts,
        max_handoffs_per_task=3,
        lease_ttl_seconds=60,
        protected_paths=(
            str(Path(tempfile.gettempdir()) / "duru_protected_vault_primary"),
            str(Path(tempfile.gettempdir()) / "duru_protected_vault_secondary"),
            str(Path(tempfile.gettempdir()) / "duru_protected_research"),
        ),
        providers=(
            ProviderConfigEntry(
                id="antigravity_g082",
                display_name="Antigravity G082 Pro",
                priority=1,
                enabled=True,
                manual_only=False,
                tos_verified=True,
                cost_tier="subscription",
                max_retries=0,
                backoff_seconds=0.0,
                cooldown_seconds=900,
            ),
            ProviderConfigEntry(
                id="nvidia_nim",
                display_name="NVIDIA API",
                priority=2,
                enabled=True,
                manual_only=False,
                tos_verified=True,
                cost_tier="free_tier",
                max_retries=max_retries_p2,
                backoff_seconds=1.0,
                cooldown_seconds=120,
                rpm_limit=40,
            ),
            ProviderConfigEntry(
                id="ollama_local",
                display_name="Ollama Yerel Model",
                priority=3,
                enabled=True,
                manual_only=False,
                tos_verified=True,
                cost_tier="free_tier",
                max_retries=1,
                backoff_seconds=1.0,
                cooldown_seconds=60,
            ),
        ),
    )


class Phase2OrchestratorTests(unittest.TestCase):
    """İstenen 9 çekirdek senaryonun sahte sağlayıcılarla izole doğrulaması."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.duru_root = self.base / "duru_runtime"
        self.workspace = self.base / "sample_project"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.paths = DuruPaths(self.duru_root)
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_orchestrator(
        self,
        registry: ProviderRegistry,
        *,
        config: SystemConfig | None = None,
        verifier: VerificationRunner | None = None,
        worker_id: str = "worker-test-1",
    ) -> TaskOrchestrator:
        return TaskOrchestrator(
            paths=self.paths,
            config=config or _default_test_config(),
            registry=registry,
            verifier=verifier,
            clock=self.clock,
            sleep_fn=self.clock.advance,
            worker_id=worker_id,
        )

    def test_01_primary_provider_completes_successfully(self) -> None:
        p1 = MockProvider(
            "antigravity_g082",
            cost_tier="subscription",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Birincil sağlayıcı görevi bitirdi.",
                    files_to_write={"app.py": "print('hello duru')\n"},
                    completed_steps=["create_app"],
                )
            ],
        )
        p2 = MockProvider("nvidia_nim", cost_tier="free_tier")
        p3 = MockProvider("ollama_local", cost_tier="free_tier")

        reg = ProviderRegistry()
        for p in (p1, p2, p3):
            reg.register(p)

        orch = self._make_orchestrator(reg)
        task_id = orch.submit_task(
            TaskEnvelope(
                title="Basit görev",
                goal="app.py oluştur",
                workspace_path=str(self.workspace),
                planned_steps=["create_app"],
                metadata={"expected_files": ["app.py"]},
            )
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "antigravity_g082")
        self.assertEqual(report.handoff_count, 0)
        self.assertEqual(len(p1.calls), 1)
        self.assertEqual(len(p2.calls), 0)
        self.assertEqual(len(p3.calls), 0)
        self.assertTrue((self.workspace / "app.py").is_file())
        self.assertTrue((self.paths.reports_dir / f"{task_id}.report.md").is_file())

    def test_02_quota_error_switches_to_second_provider(self) -> None:
        p1 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="429 RESOURCE_EXHAUSTED: rolling quota reached",
                    status_code=429,
                )
            ],
        )
        p2 = MockProvider(
            "nvidia_nim",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="NVIDIA NIM devraldı ve tamamladı.",
                    files_to_write={"result.txt": "ok\n"},
                    completed_steps=["finish"],
                )
            ],
        )
        p3 = MockProvider("ollama_local")

        reg = ProviderRegistry()
        for p in (p1, p2, p3):
            reg.register(p)

        orch = self._make_orchestrator(reg)
        task_id = orch.submit_task(
            TaskEnvelope(
                title="Kota geçiş testi",
                goal="result.txt üret",
                workspace_path=str(self.workspace),
                planned_steps=["finish"],
            )
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "nvidia_nim")
        self.assertEqual(report.handoff_count, 1)
        self.assertFalse(orch.circuit_breaker.is_available("antigravity_g082"))
        self.assertEqual(len(p2.received_handoffs), 1)
        self.assertIsNotNone(p2.received_handoffs[0])
        self.assertEqual(p2.received_handoffs[0].failure_category, ErrorCategory.QUOTA_ERROR)
        self.assertEqual(len(p3.calls), 0)

    def test_03_second_provider_error_switches_to_third_provider(self) -> None:
        p1 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="quota exceeded",
                    status_code=429,
                )
            ],
        )
        p2 = MockProvider(
            "nvidia_nim",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.CONNECTION_ERROR,
                    error_message="503 service temporarily unavailable",
                    status_code=503,
                )
            ],
        )
        p3 = MockProvider(
            "ollama_local",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Ollama yerel model görevi tamamladı.",
                    files_to_write={"ollama_done.txt": "completed by ollama\n"},
                    completed_steps=["implement"],
                )
            ],
        )

        reg = ProviderRegistry()
        for p in (p1, p2, p3):
            reg.register(p)

        orch = self._make_orchestrator(reg, config=_default_test_config(max_retries_p2=1))
        task_id = orch.submit_task(
            TaskEnvelope(
                title="Üçüncü sağlayıcı devir testi",
                goal="ollama_done.txt oluştur",
                workspace_path=str(self.workspace),
                planned_steps=["implement"],
            )
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "ollama_local")
        self.assertEqual(report.handoff_count, 2)
        self.assertEqual(len(p2.calls), 2)  # 1 ilk deneme + 1 retry
        self.assertEqual(len(p3.calls), 1)

    def test_04_unfinished_task_handoff_preserves_existing_files(self) -> None:
        p1 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    summary="Adım 1 yazıldı ancak kota doldu.",
                    files_to_write={"step1.txt": "immutable-part-1\n"},
                    completed_steps=["step_1"],
                    remaining_steps=["step_2"],
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="429 quota reached mid-task",
                    status_code=429,
                )
            ],
        )

        def verify_step1_and_write_step2(
            _env: TaskEnvelope, handoff, ws: Path
        ) -> None:
            assert handoff is not None
            assert "step1.txt" in handoff.touched_files
            assert "step1.txt" in handoff.file_checksums
            assert handoff.completed_steps == ["step_1"]
            assert handoff.remaining_steps == ["step_2"]
            assert (ws / "step1.txt").read_text(encoding="utf-8") == "immutable-part-1\n"

        p2 = MockProvider(
            "nvidia_nim",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Mevcut dosya korunarak adım 2 tamamlandı.",
                    files_to_write={"step2.txt": "part-2\n"},
                    completed_steps=["step_2"],
                    remaining_steps=[],
                    on_execute=verify_step1_and_write_step2,
                )
            ],
        )

        reg = ProviderRegistry()
        reg.register(p1)
        reg.register(p2)

        orch = self._make_orchestrator(reg)
        task_id = orch.submit_task(
            TaskEnvelope(
                title="Yarım görev dosya koruma",
                goal="step1.txt ve step2.txt üret",
                workspace_path=str(self.workspace),
                planned_steps=["step_1", "step_2"],
                metadata={"expected_files": ["step1.txt", "step2.txt"]},
            )
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.completed_steps, ["step_1", "step_2"])
        self.assertEqual(report.remaining_steps, [])
        self.assertEqual((self.workspace / "step1.txt").read_text(encoding="utf-8"), "immutable-part-1\n")
        self.assertEqual((self.workspace / "step2.txt").read_text(encoding="utf-8"), "part-2\n")

    def test_05_all_providers_unavailable(self) -> None:
        p1 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="429 quota",
                    status_code=429,
                )
            ],
        )
        p2 = MockProvider("nvidia_nim", healthy=False)
        p3 = MockProvider(
            "ollama_local",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.CONNECTION_ERROR,
                    error_message="ollama local daemon unreachable",
                    status_code=503,
                )
            ],
        )

        reg = ProviderRegistry()
        for p in (p1, p2, p3):
            reg.register(p)

        orch = self._make_orchestrator(reg)
        task_id = orch.submit_task(
            TaskEnvelope(
                title="Tüm sağlayıcılar kapalı",
                goal="Hiçbir sağlayıcı yokken temiz başarısızlık",
                workspace_path=str(self.workspace),
                planned_steps=["step_1"],
            )
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.FAILED_NO_PROVIDER)
        self.assertIsNone(report.final_provider)
        self.assertTrue((self.paths.failed_dir / f"{task_id}.json").is_file())

    def test_06_unexpected_shutdown_and_recovery(self) -> None:
        reg1 = ProviderRegistry()
        orch1 = self._make_orchestrator(reg1, worker_id="crashed-worker")
        task_id = orch1.submit_task(
            TaskEnvelope(
                title="Çökme kurtarma testi",
                goal="İki parçalı görev",
                workspace_path=str(self.workspace),
                planned_steps=["part_1", "part_2"],
                metadata={"expected_files": ["part1.py", "part2.py"]},
            )
        )

        # Çökme öncesi worker1'in görevi alıp, kilit açıp, yarım dosya + checkpoint bırakmasını simüle et
        orch1.task_store.try_claim_task(
            task_id,
            worker_id="crashed-worker",
            lease_ttl_seconds=60,
            now_ts=self.clock(),
        )
        orch1.lock_manager.acquire(
            self.workspace,
            task_id=task_id,
            worker_id="crashed-worker",
            ttl_seconds=60,
        )
        (self.workspace / "part1.py").write_text("PART1 = 1\n", encoding="utf-8")
        orch1.task_store.save_checkpoint(
            CheckpointRecord(
                task_id=task_id,
                step_index=1,
                provider_id="antigravity_g082",
                completed_steps=["part_1"],
                remaining_steps=["part_2"],
                touched_files=["part1.py"],
                summary="part1.py yazıldıktan hemen sonra kapanma yaşandı.",
            )
        )
        orch1.task_store.update_progress(
            task_id,
            status=TaskStatus.RUNNING,
            current_provider="antigravity_g082",
            attempt_count=1,
        )

        # Süre dolmuş gibi saat ilerler ve yeni orkestratör başlar
        self.clock.advance(120)

        p2 = MockProvider(
            "nvidia_nim",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Kurtarılan görev part2.py ile tamamlandı.",
                    files_to_write={"part2.py": "PART2 = 2\n"},
                    completed_steps=["part_2"],
                    remaining_steps=[],
                )
            ],
        )
        reg2 = ProviderRegistry()
        reg2.register(p2)
        orch2 = self._make_orchestrator(reg2, worker_id="fresh-worker")

        recovered = orch2.recover_interrupted_tasks()
        self.assertEqual(recovered, [task_id])
        row_after_recover = orch2.task_store.get_task_row(task_id)
        self.assertEqual(row_after_recover["status"], TaskStatus.RECOVERED_QUEUED.value)

        report = orch2.run_task(task_id)
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "nvidia_nim")
        self.assertEqual(report.completed_steps, ["part_1", "part_2"])
        self.assertEqual((self.workspace / "part1.py").read_text(encoding="utf-8"), "PART1 = 1\n")
        self.assertEqual((self.workspace / "part2.py").read_text(encoding="utf-8"), "PART2 = 2\n")

    def test_07_prevent_duplicate_task_execution(self) -> None:
        p1 = MockProvider(
            "antigravity_g082",
            actions=[ScriptedAction(succeeded=True, files_to_write={"ok.txt": "done"})],
        )
        reg = ProviderRegistry()
        reg.register(p1)
        orch = self._make_orchestrator(reg)

        task_id = orch.submit_task(
            TaskEnvelope(
                title="Çift çalıştırma engeli",
                goal="Tek seferlik çalışma",
                workspace_path=str(self.workspace),
            )
        )

        # 1) Başka bir worker tarafından RUNNING iken ikinci çalıştırma engellenmeli
        orch.task_store.try_claim_task(
            task_id, worker_id="other-worker", lease_ttl_seconds=60, now_ts=self.clock()
        )
        with self.assertRaises(DuplicateTaskExecutionError):
            orch.run_task(task_id)

        # 2) Görev serbest bırakılıp tamamlandıktan sonra yeniden çalıştırma da engellenmeli
        orch.task_store.release_claim_to_queued(task_id)
        report = orch.run_task(task_id)
        self.assertEqual(report.status, TaskStatus.COMPLETED)

        with self.assertRaises(DuplicateTaskExecutionError):
            orch.run_task(task_id)

    def test_08_auth_error_triggers_safe_halt(self) -> None:
        dummy_secret = "sk-" "dummySecretToken1234567890"
        p1 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.AUTH_ERROR,
                    error_message=f"401 Unauthorized: Authorization: Bearer {dummy_secret}",
                    status_code=401,
                )
            ],
        )
        p2 = MockProvider("nvidia_nim")
        reg = ProviderRegistry()
        reg.register(p1)
        reg.register(p2)

        orch = self._make_orchestrator(reg)
        task_id = orch.submit_task(
            TaskEnvelope(
                title="Auth güvenli duruş",
                goal="Yetkilendirme hatasında dur",
                workspace_path=str(self.workspace),
            )
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.HALTED_AUTH_REQUIRED)
        self.assertEqual(report.failure_category, ErrorCategory.AUTH_ERROR)
        self.assertEqual(len(p1.calls), 1)
        self.assertEqual(len(p2.calls), 0)  # Güvenli duruşta diğer sağlayıcıya körü körüne geçilmez
        self.assertNotIn(dummy_secret, report.failure_reason or "")
        audit_raw = self.paths.audit_log_path.read_text(encoding="utf-8")
        self.assertNotIn(dummy_secret, audit_raw)
        self.assertIn("<REDACTED>", audit_raw)

    def test_09_failed_verification_prevents_completed_status(self) -> None:
        p1 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Kod yazıldı ve her şey hazır.",
                    files_to_write={"calc.py": "def add(a, b): return a - b\n"},
                    completed_steps=["write_calc"],
                )
            ],
        )
        reg = ProviderRegistry()
        reg.register(p1)

        def failing_unit_test_hook(_env: TaskEnvelope, _ws: Path) -> VerificationCheckResult:
            return VerificationCheckResult(
                name="unit_tests",
                passed=False,
                detail="test_add başarısız: beklenen 5, alınan -1",
            )

        verifier = VerificationRunner([failing_unit_test_hook])
        orch = self._make_orchestrator(reg, verifier=verifier)
        task_id = orch.submit_task(
            TaskEnvelope(
                title="Başarısız doğrulama testi",
                goal="Toplama fonksiyonu yaz",
                workspace_path=str(self.workspace),
                planned_steps=["write_calc"],
            )
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.FAILED_VERIFICATION)
        self.assertNotEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.failure_category, ErrorCategory.VERIFICATION_ERROR)
        self.assertIsNotNone(report.verification)
        self.assertFalse(report.verification.passed)
        self.assertTrue((self.paths.failed_dir / f"{task_id}.json").is_file())
        row = orch.task_store.get_task_row(task_id)
        self.assertEqual(row["status"], TaskStatus.FAILED_VERIFICATION.value)


if __name__ == "__main__":
    unittest.main()
