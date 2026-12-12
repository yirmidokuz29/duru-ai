"""Faz 5.3 birleşik staging çekirdeği regresyon testleri.

Kapsam:
    1. Sağlayıcı sırasında görev iptali ve `DuplicateTaskExecutionError` temizliği.
    2. Ana plan iptalinde alt görevlerin atomik `CANCELLED` yapılması ve raporlanması.
    3. Dashboard plan onayında gerçek görev durumunun (`PENDING` vs `QUEUED`) döndürülmesi.
    4. AI-Memory V2 tam `run_task` regresyonu:
       - Staging ortamında gerçek SHA-256 doğrulamasının aktif olması (`startup_root`),
       - Kırmızı Kural / korumalı belge doğrulama başarısızlığında `FAILED_POLICY`,
       - SQLite `RUNNING` ve `lease_owner`/`lease_expires_at` temizliği,
       - `recover_interrupted_tasks` tekrarlanan kurtarma döngüsünün engellenmesi,
       - Her sağlayıcı çağrısından (ve devir sonrası çağrıdan) önce güven doğrulaması.
    5. Sağlayıcı politikası (`G082 -> NVIDIA NIM -> Ollama`, `allow_paid=false`) ve
       `max_total_attempts_per_task` güvenlik tavanı (`7`) doğrulaması.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from duru.governance import ai_memory_trust
from duru.intelligence.ai_memory_startup import (
    DOCUMENTS,
    PRODUCTION,
    SOURCE,
    is_authorized_installation,
    startup_root,
)
from duru.core.config import (
    DEFAULT_MAX_TOTAL_ATTEMPTS_PER_TASK,
    MAX_SAFE_TOTAL_ATTEMPTS_PER_TASK,
    ConfigValidationError,
    ProviderConfigEntry,
    SystemConfig,
    load_config,
)
from duru.core.errors import DuplicateTaskExecutionError, ErrorCategory
from duru.core.models import DuruPaths, RuntimeMode, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.interfaces.dashboard.server import DashboardServer
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock
from tests.test_phase5_1_stability import _dash_req
from tests.test_phase5_2_plans import step as make_plan_step

STAGING_ROOT = Path(__file__).resolve().parents[1]


class Phase53UnifiedCoreTests(unittest.TestCase):
    """Faz 5.3 birleşik çekirdek hata düzeltmeleri, AI-Memory V2 ve politika regresyon testleri."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.paths = DuruPaths(self.base / "runtime_state")
        self.workspace = self.base / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.clock = FakeClock()

        self.ai_memory_copy = self.base / "ai_memory_fixture"
        self._synthetic_protocol = (
            "# Sentetik AI-Memory Başlangıç Protokolü\n\n"
            "## 1. Kırmızı Kural (Anayasa)\n"
            "Test amaçlı sentetik Kırmızı Kural metni.\n\n"
            "## 2. Koruma [AIM-V2-PROTECT]\n"
            "Sentetik koruma maddesi.\n\n"
            "## 3. Katalog [AIM-V2-CATALOG]\n"
            "Sentetik katalog maddesi.\n\n"
            "## 4. Kişisel [AIM-V2-PERSONAL]\n"
            "Sentetik kişisel madde.\n"
        )
        for idx, rel in enumerate(DOCUMENTS):
            dst = self.ai_memory_copy / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            content = self._synthetic_protocol if idx == 0 else f"# Sentetik Belge {idx}\nTest fikstürü.\n"
            dst.write_text(content, encoding="utf-8")
        headings = list(re.finditer(r"^## (.+)$", self._synthetic_protocol, re.MULTILINE))
        tail = re.sub(r"^## \d+\. ", "## ", self._synthetic_protocol[headings[-3].start():], flags=re.MULTILINE)
        self._expected_red = ai_memory_trust.digest(ai_memory_trust.red_rule(self._synthetic_protocol))
        self._expected_legacy = ai_memory_trust.digest(tail)
        self.has_real_ai_memory = True
        p_red = patch.object(ai_memory_trust, "EXPECTED_RED", self._expected_red)
        p_leg = patch.object(ai_memory_trust, "EXPECTED_LEGACY", self._expected_legacy)
        p_red.start()
        p_leg.start()
        self.addCleanup(p_red.stop)
        self.addCleanup(p_leg.stop)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _chain_config(self, *, max_total_attempts: int = DEFAULT_MAX_TOTAL_ATTEMPTS_PER_TASK) -> SystemConfig:
        return SystemConfig(
            dashboard_host="127.0.0.1",
            dashboard_port=8765,
            allow_paid=False,
            auth_error_policy="safe_halt",
            max_total_attempts_per_task=max_total_attempts,
            max_handoffs_per_task=3,
            lease_ttl_seconds=60,
            providers=(
                ProviderConfigEntry(
                    id="antigravity_g082",
                    display_name="Antigravity G082 Pro",
                    priority=1,
                    cost_tier="subscription",
                    max_retries=1,
                ),
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="NVIDIA API",
                    priority=2,
                    cost_tier="free_tier",
                    max_retries=2,
                ),
                ProviderConfigEntry(
                    id="ollama_local",
                    display_name="Ollama Yerel Model",
                    priority=3,
                    cost_tier="free_tier",
                    max_retries=1,
                ),
            ),
        )

    def test_p53_01_duplicate_task_execution_error_raised_when_cancelled_mid_execution(self) -> None:
        """Hata Düzeltmesi 1: Sağlayıcı çalışırken görev iptal edildiğinde NameError yerine DuplicateTaskExecutionError fırlatılmalı."""
        holder: dict[str, TaskOrchestrator] = {}
        target_id: dict[str, str] = {}

        def _cancel_while_running(_env: TaskEnvelope, _handoff, _ws: Path) -> None:
            ok = holder["orch"].cancel_task(target_id["id"], reason="Çalışma sırasında iptal")
            self.assertTrue(ok)

        reg = ProviderRegistry()
        reg.register(
            MockProvider(
                "antigravity_g082",
                actions=[ScriptedAction(succeeded=True, on_execute=_cancel_while_running)],
            )
        )
        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._chain_config(),
            registry=reg,
            clock=self.clock,
            ai_memory_source=self.ai_memory_copy if self.has_real_ai_memory else None,
        )
        holder["orch"] = orch
        tid = orch.submit_task(
            TaskEnvelope(title="Anlık iptal", goal="Çalışırken iptal et", workspace_path=str(self.workspace))
        )
        target_id["id"] = tid

        with self.assertRaises(DuplicateTaskExecutionError):
            orch.run_task(tid)

        row = orch.task_store.get_task_row(tid)
        self.assertIsNotNone(row)
        self.assertEqual(row["status"], TaskStatus.CANCELLED.value)
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(row["lease_expires_at"])

    def test_p53_02_cancelling_parent_plan_cancels_unfinished_children_only(self) -> None:
        """Hata Düzeltmesi 3: Ana plan iptal edildiğinde tamamlanmamış alt görevler CANCELLED yapılmalı, tamamlanmış alt görev korunmalı."""
        reg = ProviderRegistry()
        reg.register(
            MockProvider(
                "antigravity_g082",
                actions=[ScriptedAction(succeeded=True, files_to_write={"first.txt": "first"})],
            )
        )
        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._chain_config(),
            registry=reg,
            clock=self.clock,
            ai_memory_source=self.ai_memory_copy if self.has_real_ai_memory else None,
        )
        parent_id = orch.submit_task(
            TaskEnvelope(title="Ana plan", goal="Üç adımlı plan", workspace_path=str(self.workspace)),
            plan=[
                make_plan_step("first"),
                make_plan_step("second", ["first"]),
                make_plan_step("third", ["second"]),
            ],
        )
        c1, c2, c3 = [row["task_id"] for row in orch.task_store.plan_children(parent_id)]

        # 1. alt görevi çalıştırıp tamamla, 2. alt görevi QUEUED durumuna ilerlet, 3. alt görev PENDING kalsın
        orch.plans.advance()
        self.assertEqual(orch.run_task(c1).status, TaskStatus.COMPLETED)
        orch.plans.advance()
        self.assertEqual(orch.task_store.get_task_row(c2)["status"], TaskStatus.QUEUED.value)
        self.assertEqual(orch.task_store.get_task_row(c3)["status"], TaskStatus.PENDING.value)

        # Ana planı iptal et
        self.assertTrue(orch.cancel_task(parent_id, reason="Kullanıcı ana planı durdurdu."))

        self.assertEqual(orch.task_store.get_task_row(parent_id)["status"], TaskStatus.CANCELLED.value)
        self.assertEqual(orch.task_store.get_task_row(c1)["status"], TaskStatus.COMPLETED.value)
        self.assertEqual(orch.task_store.get_task_row(c2)["status"], TaskStatus.CANCELLED.value)
        self.assertEqual(orch.task_store.get_task_row(c3)["status"], TaskStatus.CANCELLED.value)

        for cancelled_id in (parent_id, c2, c3):
            row = orch.task_store.get_task_row(cancelled_id)
            self.assertIsNone(row["lease_owner"])
            self.assertIsNone(row["lease_expires_at"])
            rep = orch.task_store.get_report(cancelled_id)
            self.assertIsNotNone(rep)
            self.assertEqual(rep["status"], TaskStatus.CANCELLED.value)

        # İptal sonrası plan ilerletilmeye veya alt görev çalıştırılmaya çalışıldığında çalışmamalı
        orch.plans.advance()
        with self.assertRaises(DuplicateTaskExecutionError):
            orch.run_task(c2)

    def test_p53_03_dashboard_approve_returns_actual_task_status_for_plan_and_single_task(self) -> None:
        """Hata Düzeltmesi 4: Dashboard onay uç noktası plan ana görevi için PENDING, tekil görev için QUEUED döndürmeli."""
        cfg_path = self.base / "providers.toml"
        cfg_path.write_text((STAGING_ROOT / "config" / "providers.toml").read_text(encoding="utf-8"), encoding="utf-8")
        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082"))
        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._chain_config(),
            registry=reg,
            clock=self.clock,
            ai_memory_source=self.ai_memory_copy if self.has_real_ai_memory else None,
        )
        server = DashboardServer(orch, config_path=cfg_path, host="127.0.0.1", port=0, runtime_mode=RuntimeMode.TEST)
        server.start()
        self.addCleanup(server.stop)

        # 1) Yüksek riskli ana plan -> NEEDS_APPROVAL -> onay sonrası gerçek durum PENDING olmalı
        risky_step = make_plan_step("deploy")
        risky_step["goal"] = "git push ile gönder"
        st_plan, sub_plan = _dash_req(
            server.port,
            "POST",
            "/api/tasks",
            csrf=server.csrf_token,
            body_obj={
                "title": "Onaylı plan",
                "goal": "Plan çalıştır",
                "workspace_path": str(self.workspace),
                "plan": [risky_step],
            },
        )
        self.assertEqual(st_plan, 201)
        self.assertEqual(sub_plan["status"], TaskStatus.NEEDS_APPROVAL.value)

        st_app_plan, app_plan = _dash_req(
            server.port,
            "POST",
            f"/api/tasks/{sub_plan['task_id']}/approve",
            csrf=server.csrf_token,
            body_obj={},
        )
        self.assertEqual(st_app_plan, 200)
        self.assertEqual(app_plan["status"], TaskStatus.PENDING.value)
        self.assertEqual(
            orch.task_store.get_task_row(sub_plan["task_id"])["status"],
            TaskStatus.PENDING.value,
        )

        # 2) Yüksek riskli tekil görev -> NEEDS_APPROVAL -> onay sonrası gerçek durum QUEUED olmalı
        st_single, sub_single = _dash_req(
            server.port,
            "POST",
            "/api/tasks",
            csrf=server.csrf_token,
            body_obj={
                "title": "Onaylı tekil görev",
                "goal": "git push çalıştır",
                "workspace_path": str(self.workspace),
            },
        )
        self.assertEqual(st_single, 201)
        self.assertEqual(sub_single["status"], TaskStatus.NEEDS_APPROVAL.value)

        st_app_single, app_single = _dash_req(
            server.port,
            "POST",
            f"/api/tasks/{sub_single['task_id']}/approve",
            csrf=server.csrf_token,
            body_obj={},
        )
        self.assertEqual(st_app_single, 200)
        self.assertEqual(app_single["status"], TaskStatus.QUEUED.value)

    def test_p53_04_ai_memory_run_task_failure_clears_lease_and_prevents_recovery_loop(self) -> None:
        """Hata Düzeltmesi 2 & AI-Memory Regresyonu: Kırmızı Kural hatasında FAILED_POLICY, lease temizliği ve kurtarma döngüsü engeli."""
        # Staging kurulumunun gerçek doğrulama için yetkili olduğunu ve rastgele dizinlerin yetkisiz olduğunu doğrula
        self.assertTrue(is_authorized_installation(PRODUCTION))
        self.assertTrue(is_authorized_installation(STAGING_ROOT))
        self.assertEqual(startup_root(STAGING_ROOT), SOURCE)
        self.assertIsNone(startup_root(self.base))

        # Kırmızı Kural metnini boz -> SHA-256 doğrulaması başarısız olmalı
        tampered_dir = self.base / "tampered_ai_memory"
        shutil.copytree(self.ai_memory_copy, tampered_dir)
        proto_file = tampered_dir / DOCUMENTS[0]
        proto_file.write_text(
            proto_file.read_text(encoding="utf-8").replace("Kırmızı Kural", "Değiştirilmiş Kural", 1),
            encoding="utf-8",
        )

        g082 = MockProvider("antigravity_g082", actions=[ScriptedAction(succeeded=True)])
        reg = ProviderRegistry()
        reg.register(g082)
        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._chain_config(),
            registry=reg,
            clock=self.clock,
            ai_memory_source=tampered_dir,
        )
        tid = orch.submit_task(
            TaskEnvelope(title="Bozuk protokol testi", goal="Çalışmamalı", workspace_path=str(self.workspace))
        )
        with (
            patch.object(ai_memory_trust, "EXPECTED_RED", self._expected_red),
            patch.object(ai_memory_trust, "EXPECTED_LEGACY", self._expected_legacy),
        ):
            report = orch.run_task(tid)

        self.assertEqual(report.status, TaskStatus.FAILED_POLICY)
        self.assertEqual(report.failure_category, ErrorCategory.POLICY_BLOCK)
        self.assertIn("PROTOKOL TAMAMLANAMADI:", report.failure_reason or "")
        self.assertEqual(len(g082.calls), 0)

        # SQLite'da RUNNING kalmamalı ve lease alanları tamamen temizlenmiş olmalı
        row = orch.task_store.get_task_row(tid)
        self.assertIsNotNone(row)
        self.assertEqual(row["status"], TaskStatus.FAILED_POLICY.value)
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(row["lease_expires_at"])

        # Zaman ilerlese bile recover_interrupted_tasks bu görevi tekrar kuyruğa almamalı (sonsuz kurtarma döngüsü engeli)
        self.clock.advance(3600)
        recovered = orch.recover_interrupted_tasks(dead_worker_ids={orch.worker_id})
        self.assertEqual(recovered, [])
        self.assertEqual(orch.task_store.get_task_row(tid)["status"], TaskStatus.FAILED_POLICY.value)

    def test_p53_05_ai_memory_revalidated_before_every_provider_call_and_halts_on_mid_run_tamper(self) -> None:
        """AI-Memory Regresyonu: İlk sağlayıcıdan sonra protokol bozulursa ikinci sağlayıcı çağrılmadan FAILED_POLICY ile durmalı."""
        live_copy = self.base / "live_ai_memory"
        shutil.copytree(self.ai_memory_copy, live_copy)
        seen_goals: list[str] = []

        def _g082_quota_then_tamper(env: TaskEnvelope, _handoff, ws: Path) -> None:
            seen_goals.append(env.goal)
            (ws / "partial.txt").write_text("step1_ok", encoding="utf-8")
            # G082 kota hatası verdikten hemen sonra protokol dosyası bozulsun
            target = live_copy / DOCUMENTS[0]
            target.write_text(target.read_text(encoding="utf-8") + "\nYetkisiz ekleme\n", encoding="utf-8")

        g082 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="429 quota",
                    completed_steps=["step1"],
                    remaining_steps=["step2"],
                    on_execute=_g082_quota_then_tamper,
                )
            ],
        )
        nim = MockProvider("nvidia_nim", actions=[ScriptedAction(succeeded=True)])
        ollama = MockProvider("ollama_local", actions=[ScriptedAction(succeeded=True)])
        reg = ProviderRegistry()
        for p in (g082, nim, ollama):
            reg.register(p)

        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._chain_config(),
            registry=reg,
            clock=self.clock,
            ai_memory_source=live_copy,
        )
        tid = orch.submit_task(
            TaskEnvelope(
                title="Sağlayıcılar arası güven doğrulaması",
                goal="İki adımlı görev",
                workspace_path=str(self.workspace),
                planned_steps=["step1", "step2"],
            )
        )
        with (
            patch.object(ai_memory_trust, "EXPECTED_RED", self._expected_red),
            patch.object(ai_memory_trust, "EXPECTED_LEGACY", self._expected_legacy),
        ):
            report = orch.run_task(tid)

        # 1. sağlayıcı doğrulanmış protokolle çağrıldı
        self.assertEqual(len(seen_goals), 1)
        self.assertIn("AIM-V2-PROTECT", seen_goals[0])
        # 2. ve 3. sağlayıcılar protokol bozulduğu için hiç çağrılmadı ve görev FAILED_POLICY ile güvenli durdu
        self.assertEqual(len(nim.calls), 0)
        self.assertEqual(len(ollama.calls), 0)
        self.assertEqual(report.status, TaskStatus.FAILED_POLICY)
        self.assertEqual(report.failure_category, ErrorCategory.POLICY_BLOCK)

        row = orch.task_store.get_task_row(tid)
        self.assertEqual(row["status"], TaskStatus.FAILED_POLICY.value)
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(row["lease_expires_at"])

        self.clock.advance(3600)
        self.assertEqual(orch.recover_interrupted_tasks(), [])

    def test_p53_06_task_attempt_budget_justified_at_7_and_rejects_8_or_paid(self) -> None:
        """Görev Limitleri & Politika: 3 sağlayıcının (2+3+2=7) tam bütçesi çalışmalı, 8 ve allow_paid=true reddedilmeli."""
        self.assertEqual(DEFAULT_MAX_TOTAL_ATTEMPTS_PER_TASK, 7)
        self.assertEqual(MAX_SAFE_TOTAL_ATTEMPTS_PER_TASK, 7)

        bad_attempts_toml = self.base / "attempts_8.toml"
        bad_attempts_toml.write_text(
            '[system]\ndashboard_host = "127.0.0.1"\nmax_total_attempts_per_task = 8\n',
            encoding="utf-8",
        )
        with self.assertRaises(ConfigValidationError):
            load_config(bad_attempts_toml)

        bad_paid_toml = self.base / "allow_paid_true.toml"
        bad_paid_toml.write_text(
            '[system]\ndashboard_host = "127.0.0.1"\nallow_paid = true\n',
            encoding="utf-8",
        )
        with self.assertRaises(ConfigValidationError):
            load_config(bad_paid_toml)

        # En kötü geçici hata senaryosu: G082 2 deneme (1+1 retry) başaramaz -> NVIDIA 3 deneme (1+2 retry) başaramaz ->
        # Ollama 1. denemede geçici hata alıp 2. denemede (toplam 7. deneme) görevi başarıyla tamamlar.
        g082 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(succeeded=False, error_category=ErrorCategory.TIMEOUT_ERROR, error_message="t1"),
                ScriptedAction(succeeded=False, error_category=ErrorCategory.TIMEOUT_ERROR, error_message="t2"),
            ],
        )
        nim = MockProvider(
            "nvidia_nim",
            actions=[
                ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="n1"),
                ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="n2"),
                ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="n3"),
            ],
        )
        ollama = MockProvider(
            "ollama_local",
            actions=[
                ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="o1"),
                ScriptedAction(
                    succeeded=True,
                    summary="7. denemede yerel Ollama tamamladı.",
                    files_to_write={"final.txt": hashlib.sha256(b"ok").hexdigest()},
                ),
            ],
        )
        reg = ProviderRegistry()
        for p in (g082, nim, ollama):
            reg.register(p)

        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._chain_config(max_total_attempts=7),
            registry=reg,
            clock=self.clock,
            sleep_fn=self.clock.advance,
            ai_memory_source=self.ai_memory_copy if self.has_real_ai_memory else None,
        )
        tid = orch.submit_task(
            TaskEnvelope(
                title="Tam 7 deneme bütçesi",
                goal="final.txt dosyasını üret",
                workspace_path=str(self.workspace),
                metadata={"expected_files": ["final.txt"]},
            )
        )
        report = orch.run_task(tid)
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "ollama_local")
        self.assertEqual(report.handoff_count, 2)
        self.assertEqual([len(g082.calls), len(nim.calls), len(ollama.calls)], [2, 3, 2])


if __name__ == "__main__":
    unittest.main()
