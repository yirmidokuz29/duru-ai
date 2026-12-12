"""Faz 2 güvenlik, kilitleme, yapılandırılabilir öncelik ve ortak hafıza testleri."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from duru.core.config import ProviderConfigEntry, SystemConfig, load_config
from duru.core.errors import (
    ConfigValidationError,
    DuplicateTaskExecutionError,
    ErrorCategory,
    ProtectedPathError,
    WorkspaceLockConflictError,
)
from duru.core.models import DuruPaths, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock


class Phase2SafetyAndConfigTests(unittest.TestCase):
    """Kilitleme, korunan yollar, dinamik öncelik, inbox ve sır hijyeni testleri."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.paths = DuruPaths(self.base / "duru_runtime")
        self.workspace = self.base / "proj"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_config(self) -> SystemConfig:
        return SystemConfig(
            dashboard_host="127.0.0.1",
            dashboard_port=8765,
            allow_paid=False,
            auth_error_policy="safe_halt",
            max_total_attempts_per_task=4,
            max_handoffs_per_task=2,
            lease_ttl_seconds=60,
            protected_paths=(
                str(self.base / "protected_vault_a"),
                str(self.base / "protected_vault_b"),
                str(self.base / "protected_research"),
            ),
            providers=(
                ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1),
                ProviderConfigEntry(id="nvidia_nim", display_name="NVIDIA", priority=2),
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=3),
            ),
        )

    def test_10_concurrent_workspace_conflict_blocked(self) -> None:
        reg = ProviderRegistry()
        orch1 = TaskOrchestrator(
            paths=self.paths, config=self._base_config(), registry=reg, clock=self.clock, worker_id="w1"
        )
        orch2 = TaskOrchestrator(
            paths=self.paths, config=self._base_config(), registry=reg, clock=self.clock, worker_id="w2"
        )

        sub_dir = self.workspace / "module_a"
        sub_dir.mkdir(parents=True, exist_ok=True)

        t1 = orch1.submit_task(
            TaskEnvelope(title="Görev 1", goal="Kök dizinde çalış", workspace_path=str(self.workspace))
        )
        t2 = orch2.submit_task(
            TaskEnvelope(title="Görev 2", goal="Alt dizinde eşzamanlı çalış", workspace_path=str(sub_dir))
        )

        orch1.lock_manager.acquire(self.workspace, task_id=t1, worker_id="w1", ttl_seconds=60)
        with self.assertRaises(WorkspaceLockConflictError):
            orch2.run_task(t2)

        # Çakışma sonrası t2 bozulmadan QUEUED kalmalı
        self.assertEqual(orch2.task_store.get_task_row(t2)["status"], TaskStatus.QUEUED.value)
        orch1.lock_manager.release(self.workspace, task_id=t1, worker_id="w1")

    def test_11_protected_paths_blocked(self) -> None:
        protected_target = self.base / "protected_vault_a"
        protected_target.mkdir(parents=True, exist_ok=True)
        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._base_config(),
            registry=ProviderRegistry(),
            clock=self.clock,
        )
        with self.assertRaises(ProtectedPathError):
            orch.submit_task(
                TaskEnvelope(
                    title="Yasak hedef",
                    goal="Korunan klasöre yazma dene",
                    workspace_path=str(protected_target),
                )
            )

    def test_12_configurable_provider_priority_and_loopback_validation(self) -> None:
        toml_file = self.base / "custom_providers.toml"
        toml_file.write_text(
            """
[system]
dashboard_host = "127.0.0.1"
dashboard_port = 8765
allow_paid = false

[[providers]]
id = "antigravity_g082"
display_name = "G082"
priority = 3
enabled = true
tos_verified = true

[[providers]]
id = "nvidia_nim"
display_name = "NVIDIA"
priority = 1
enabled = true
tos_verified = true

[[providers]]
id = "ollama_local"
display_name = "Ollama"
priority = 2
enabled = true
tos_verified = true

[[providers]]
id = "codex_plus"
display_name = "Codex"
priority = 4
enabled = true
tos_verified = true

[[providers]]
id = "antigravity_g035"
display_name = "G035"
priority = 5
enabled = false
manual_only = true
tos_verified = false
""",
            encoding="utf-8",
        )
        cfg = load_config(toml_file)
        # Görev zincirinde yalnızca izin verilen sağlayıcılar yer almalı (Codex ve G035 zincir dışı)
        self.assertEqual(
            [p.id for p in cfg.ordered_providers()],
            ["nvidia_nim", "ollama_local", "antigravity_g082"],
        )
        reg = ProviderRegistry()
        for pid in ("antigravity_g082", "nvidia_nim", "ollama_local"):
            reg.register(
                MockProvider(
                    pid,
                    actions=[ScriptedAction(succeeded=True, files_to_write={"out.txt": pid})],
                )
            )

        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
        task_id = orch.submit_task(
            TaskEnvelope(title="Öncelik değişimi", goal="Sıra TOML'dan gelsin", workspace_path=str(self.workspace))
        )
        report = orch.run_task(task_id)
        self.assertEqual(report.final_provider, "nvidia_nim")

        # Gerçek config/providers.toml dosyasının salt-okunur doğrulaması (aktif sağlayıcı sırası kesin)
        real_cfg = load_config(Path(__file__).resolve().parents[1] / "config" / "providers.toml")
        self.assertEqual(real_cfg.dashboard_host, "127.0.0.1")
        self.assertEqual(
            [p.id for p in real_cfg.ordered_providers() if p.is_auto_eligible(allow_paid=real_cfg.allow_paid)],
            ["antigravity_g082", "nvidia_nim", "ollama_local"],
        )
        self.assertIsNone(real_cfg.get_provider("antigravity_g035"))
        self.assertIsNone(real_cfg.get_provider("codex_plus"))

        # 0.0.0.0 dashboard host reddedilmeli
        bad_host_toml = self.base / "bad_host.toml"
        bad_host_toml.write_text('[system]\ndashboard_host = "0.0.0.0"\n', encoding="utf-8")
        with self.assertRaises(ConfigValidationError):
            load_config(bad_host_toml)

        # ToS doğrulamasız otomatik sağlayıcı reddedilmeli
        bad_tos_toml = self.base / "bad_tos.toml"
        bad_tos_toml.write_text(
            '[system]\ndashboard_host = "127.0.0.1"\n[[providers]]\nid = "ollama_local"\nenabled = true\nmanual_only = false\ntos_verified = false\n',
            encoding="utf-8",
        )
        with self.assertRaises(ConfigValidationError):
            load_config(bad_tos_toml)

    def test_13_inbox_ingestion_dedupe_and_secret_redaction(self) -> None:
        self.paths.ensure_dirs()
        dummy_nv = "nvapi-" "dummySecretKey9876543210"
        (self.paths.inbox_dir / "01_task.json").write_text(
            json.dumps(
                {
                    "title": "Inbox görevi",
                    "goal": f"Bu görevde sır geçebilir: api_key={dummy_nv}",
                    "workspace_path": str(self.workspace),
                    "dedupe_key": "uniq-inbox-1",
                }
            ),
            encoding="utf-8",
        )
        (self.paths.inbox_dir / "02_duplicate.json").write_text(
            json.dumps(
                {
                    "title": "Yinelenen görev",
                    "goal": "Aynı dedupe_key ile reddedilmeli",
                    "workspace_path": str(self.workspace),
                    "dedupe_key": "uniq-inbox-1",
                }
            ),
            encoding="utf-8",
        )

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082"))
        orch = TaskOrchestrator(paths=self.paths, config=self._base_config(), registry=reg, clock=self.clock)

        ingested = orch.ingest_inbox()
        self.assertEqual(len(ingested), 1)
        self.assertTrue(ingested[0].startswith("task-"))
        self.assertTrue((self.paths.failed_dir / "rejected_02_duplicate.json").is_file())

        report = orch.run_task(ingested[0])
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertNotIn(dummy_nv, report.goal)
        self.assertNotIn(dummy_nv, self.paths.audit_log_path.read_text(encoding="utf-8"))
        self.assertNotIn(dummy_nv, self.paths.project_memory_json_path.read_text(encoding="utf-8"))

        with self.assertRaises(DuplicateTaskExecutionError):
            orch.submit_task(
                TaskEnvelope(
                    title="Tekrar",
                    goal="Aynı dedupe_key",
                    workspace_path=str(self.workspace),
                    dedupe_key="uniq-inbox-1",
                )
            )

    def test_14_infinite_retry_loop_prevention_and_shared_memory(self) -> None:
        cfg = self._base_config()
        # İlk görev p1 ile başarılı olsun ve ortak hafızaya yazsın
        p1_ok = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="İlk görev mimari dosyayı oluşturdu.",
                    files_to_write={"core_mod.py": "X = 1\n"},
                    completed_steps=["init_mod"],
                )
            ],
        )
        reg1 = ProviderRegistry()
        reg1.register(p1_ok)
        orch1 = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg1, clock=self.clock)
        t1 = orch1.submit_task(
            TaskEnvelope(title="İlk görev", goal="core_mod.py yaz", workspace_path=str(self.workspace))
        )
        r1 = orch1.run_task(t1)
        self.assertEqual(r1.status, TaskStatus.COMPLETED)

        # İkinci görevde tüm sağlayıcılar sürekli RUNTIME_ERROR versin -> max_total_attempts_per_task (4) durdurmalı
        p1_fail = MockProvider(
            "antigravity_g082",
            actions=[ScriptedAction(succeeded=False, error_category=ErrorCategory.RUNTIME_ERROR, error_message="crash 1")],
        )
        p2_fail = MockProvider(
            "nvidia_nim",
            actions=[ScriptedAction(succeeded=False, error_category=ErrorCategory.RUNTIME_ERROR, error_message="crash 2")],
        )
        p3_fail = MockProvider(
            "ollama_local",
            actions=[ScriptedAction(succeeded=False, error_category=ErrorCategory.RUNTIME_ERROR, error_message="crash 3")],
        )
        reg2 = ProviderRegistry()
        for p in (p1_fail, p2_fail, p3_fail):
            reg2.register(p)

        orch2 = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg2, clock=self.clock)
        t2 = orch2.submit_task(
            TaskEnvelope(title="Sonsuz döngü testi", goal="Çalışmayı dene", workspace_path=str(self.workspace))
        )
        r2 = orch2.run_task(t2)

        self.assertEqual(r2.status, TaskStatus.FAILED_EXHAUSTED)
        total_calls = len(p1_fail.calls) + len(p2_fail.calls) + len(p3_fail.calls)
        self.assertLessEqual(total_calls, cfg.max_total_attempts_per_task)

        # Ortak proje hafızasının 2. görev handoff paketine taşındığını doğrula
        self.assertGreaterEqual(len(p2_fail.received_handoffs), 1)
        handoff_for_p2 = p2_fail.received_handoffs[0]
        self.assertIsNotNone(handoff_for_p2)
        self.assertIn("core_mod.py", handoff_for_p2.project_memory_snapshot.get("known_files", []))


if __name__ == "__main__":
    unittest.main()
