"""Faz 5.1 sistem kararlılığı, NVIDIA model/sınır yapılandırması, araç turu doğrulaması ve sağlık/hazırlık ayrımı testleri."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from duru.core.config import NVIDIA_CODING_MODELS, ProviderConfigEntry, SystemConfig, load_config
from duru.core.errors import ErrorCategory
from duru.core.models import DuruPaths, PermissionLevel, RuntimeMode, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.operations.runtime_app import DuruRuntime
from duru.interfaces.dashboard.server import DashboardServer
from duru.interfaces.mcp.server import collect_provider_statuses
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.nvidia_nim import HttpTransportResponse, NvidiaNimAdapter
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock

STAGING_OR_REPO_ROOT = Path(__file__).resolve().parents[1]


def _dash_req(
    port: int,
    method: str,
    path: str,
    *,
    csrf: str | None = None,
    body_obj: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Host": f"127.0.0.1:{port}"}
        if csrf:
            headers["X-Duru-CSRF"] = csrf
        raw = None
        if body_obj is not None:
            raw = json.dumps(body_obj).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(text)
    finally:
        conn.close()


class Phase51StabilityTests(unittest.TestCase):
    """Faz 5.1 için 8 kapsamlı sistem kararlılığı ve güvenlik testi."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.paths = DuruPaths(self.base / "runtime_data")
        self.workspace = self.base / "ws"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_p51_01_default_nvidia_model_is_nemotron_and_qwen_removed(self) -> None:
        cfg = load_config(STAGING_OR_REPO_ROOT / "config" / "providers.toml")
        active_ids = [
            p.id for p in cfg.ordered_providers() if p.is_auto_eligible(allow_paid=cfg.allow_paid)
        ]
        self.assertEqual(
            active_ids,
            ["antigravity_g082", "nvidia_nim", "ollama_local"],
        )
        self.assertIsNone(cfg.get_provider("antigravity_g035"))
        self.assertIsNone(cfg.get_provider("codex_plus"))

        nv = cfg.get_provider("nvidia_nim")
        self.assertIsNotNone(nv)
        self.assertEqual(nv.model, "nvidia/nemotron-3.5-lightning-30b-a3b")
        self.assertEqual(NVIDIA_CODING_MODELS[0], "nvidia/nemotron-3.5-lightning-30b-a3b")
        self.assertNotIn("qwen/qwen2.5-coder-32b-instruct", NVIDIA_CODING_MODELS)
        self.assertNotIn("qwen/qwen2.5-coder-32b-instruct", nv.fallback_models)

        reg = ProviderRegistry.from_config(cfg)
        nim_adapter = reg.get("nvidia_nim")
        self.assertIsInstance(nim_adapter, NvidiaNimAdapter)
        self.assertEqual(nim_adapter._model, "nvidia/nemotron-3.5-lightning-30b-a3b")
        self.assertEqual(nim_adapter._max_tool_rounds, nv.max_tool_rounds)
        self.assertEqual(nim_adapter._timeout_seconds, nv.timeout_seconds)
        self.assertEqual(nim_adapter._http_max_retries, nv.http_max_retries)

    def test_p51_02_nvidia_configurable_limits_http_retry_and_model_fallback(self) -> None:
        calls: list[dict[str, Any]] = []
        sleeps: list[float] = []

        def fake_transport(method, url, _headers, payload, timeout):
            calls.append({"method": method, "url": url, "payload": payload, "timeout": timeout})
            idx = len(calls)
            if idx == 1:
                return HttpTransportResponse(503, {"Retry-After": "0.25"}, "Service temporarily unavailable")
            if idx == 2:
                return HttpTransportResponse(404, {}, '{"error":"model unavailable_primary not found"}')
            return HttpTransportResponse(
                200,
                {},
                json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "Yedek model ile tamamlandı.",
                                }
                            }
                        ]
                    }
                ),
            )

        entry = ProviderConfigEntry(
            id="nvidia_nim",
            display_name="NVIDIA API",
            priority=3,
            model="nvidia/unavailable_primary",
            fallback_models=("nvidia/nemotron-3.5-lightning-30b-a3b",),
            timeout_seconds=77,
            backoff_seconds=0.5,
            http_max_retries=2,
            max_tool_rounds=6,
            max_tokens=3333,
        )
        nim = NvidiaNimAdapter.from_config(entry)
        nim._transport = fake_transport
        nim._api_key_provider = lambda: "nvapi-" "dummyKeyForRetryTest1234"
        nim._sleep_fn = sleeps.append

        res = nim.execute(
            TaskEnvelope(title="Retry & fallback", goal="Tamamla", workspace_path=str(self.workspace)),
            None,
            self.workspace,
        )
        self.assertTrue(res.succeeded)
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0]["timeout"], 77.0)
        self.assertEqual(calls[0]["payload"]["max_tokens"], 3333)
        self.assertEqual(calls[0]["payload"]["model"], "nvidia/unavailable_primary")
        self.assertEqual(calls[2]["payload"]["model"], "nvidia/nemotron-3.5-lightning-30b-a3b")
        self.assertEqual(sleeps, [0.25])

    def test_p51_03_tool_round_limit_safe_verification_completes_valid_file(self) -> None:
        round_idx = 0

        def fake_transport(_method, _url, _headers, _payload, _timeout):
            nonlocal round_idx
            round_idx += 1
            if round_idx == 1:
                tool_call = {
                    "id": "call_write_1",
                    "type": "function",
                    "function": {
                        "name": "write_file",
                        "arguments": json.dumps(
                            {"path": "NEMOTRON_OK.txt", "content": "PHASE_5_1_VERIFIED_OK"}
                        ),
                    },
                }
            else:
                tool_call = {
                    "id": f"call_read_{round_idx}",
                    "type": "function",
                    "function": {
                        "name": "read_file",
                        "arguments": json.dumps({"path": "NEMOTRON_OK.txt"}),
                    },
                }
            return HttpTransportResponse(
                200,
                {},
                json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": [tool_call],
                                }
                            }
                        ]
                    }
                ),
            )

        nim = NvidiaNimAdapter(
            model="nvidia/nemotron-3.5-lightning-30b-a3b",
            max_tool_rounds=2,
            transport=fake_transport,
            api_key_provider=lambda: "nvapi-" "dummyKeyForRoundLimit123",
        )
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            providers=(
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="NVIDIA API",
                    priority=1,
                    max_retries=0,
                    max_tool_rounds=2,
                ),
            ),
        )
        reg = ProviderRegistry()
        reg.register(nim)
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)

        tid = orch.submit_task(
            TaskEnvelope(
                title="Tur sınırı doğrulaması",
                goal="Yalnızca NEMOTRON_OK.txt dosyasını oluştur ve içine PHASE_5_1_VERIFIED_OK yaz.",
                workspace_path=str(self.workspace),
                planned_steps=["NEMOTRON_OK.txt oluştur"],
            )
        )
        orch.set_task_tool_policy(
            tid,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(tid)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "nvidia_nim")
        self.assertEqual(
            report.provider_attempts[0]["outcome"],
            "completed_after_tool_round_verification",
        )
        self.assertEqual(
            (self.workspace / "NEMOTRON_OK.txt").read_text(encoding="utf-8"),
            "PHASE_5_1_VERIFIED_OK",
        )

    def test_p51_04_tool_round_limit_rejects_missing_or_empty_file_and_hands_off(self) -> None:
        # Senaryo: Hedef hem part1.txt hem part2.txt istiyor; NIM yalnızca part1.txt yazıp tur sınırına takılıyor.
        # Güvenli doğrulama bunu COMPLETED saymamalı ve son seçenek olan Ollama'ya HandoffPacket ile devretmelidir!
        def fake_partial_transport(_method, _url, _headers, _payload, _timeout):
            return HttpTransportResponse(
                200,
                {},
                json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": [
                                        {
                                            "id": "call_1",
                                            "type": "function",
                                            "function": {
                                                "name": "write_file",
                                                "arguments": json.dumps(
                                                    {"path": "part1.txt", "content": "BIRINCI_DOSYA"}
                                                ),
                                            },
                                        }
                                    ],
                                }
                            }
                        ]
                    }
                ),
            )

        nim = NvidiaNimAdapter(
            max_tool_rounds=1,
            transport=fake_partial_transport,
            api_key_provider=lambda: "nvapi-" "dummyKeyPartial12345",
        )
        ollama_mock = MockProvider(
            "ollama_local",
            cost_tier="free_tier",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Eksik part2.txt tamamlandı.",
                    files_to_write={"part2.txt": "IKINCI_DOSYA"},
                )
            ],
        )
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            providers=(
                ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=1, max_retries=0),
                ProviderConfigEntry(
                    id="ollama_local",
                    display_name="Ollama",
                    priority=2,
                    cost_tier="free_tier",
                    max_retries=0,
                ),
            ),
        )
        reg = ProviderRegistry()
        reg.register(nim)
        reg.register(ollama_mock)
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)

        tid = orch.submit_task(
            TaskEnvelope(
                title="Yarım kalan tur sınırı devri",
                goal="Çalışma alanında part1.txt ve part2.txt dosyalarını oluştur.",
                workspace_path=str(self.workspace),
            )
        )
        orch.set_task_tool_policy(
            tid,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(tid)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "ollama_local")
        self.assertEqual(report.handoff_count, 1)
        self.assertEqual((self.workspace / "part1.txt").read_text(encoding="utf-8"), "BIRINCI_DOSYA")
        self.assertEqual((self.workspace / "part2.txt").read_text(encoding="utf-8"), "IKINCI_DOSYA")

    def test_p51_05_health_status_and_task_readiness_separated(self) -> None:
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            providers=(
                ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1, cost_tier="subscription"),
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="NIM",
                    priority=2,
                    cost_tier="free_tier",
                    api_key_env="NVIDIA_NIM_API_KEY",
                ),
                ProviderConfigEntry(
                    id="ollama_local",
                    display_name="Ollama",
                    priority=3,
                    cost_tier="free_tier",
                    manual_only=True,
                ),
                ProviderConfigEntry(
                    id="codex_plus",
                    display_name="Codex",
                    priority=4,
                    cost_tier="subscription",
                ),
                ProviderConfigEntry(
                    id="antigravity_g035",
                    display_name="G035",
                    priority=5,
                    enabled=False,
                    manual_only=True,
                    tos_verified=False,
                ),
            ),
        )
        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082"))
        reg.register(MockProvider("nvidia_nim"))
        reg.register(MockProvider("ollama_local"))
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)

        # G082 kota beklemesinde -> Teknik sağlık HEALTHY kalmalı, görev hazırlığı beklemede (can_accept_tasks=False) olmalı!
        orch.circuit_breaker.record_failure(
            "antigravity_g082",
            category=ErrorCategory.QUOTA_ERROR,
            message="429 quota",
            cooldown_seconds=120,
        )

        with (
            patch("duru.interfaces.mcp.server.resolve_agy_binary", return_value="C:/agy.exe"),
            patch.dict(os.environ, {}, clear=False),
        ):
            os.environ.pop("NVIDIA_NIM_API_KEY", None)
            statuses = {p["id"]: p for p in collect_provider_statuses(orch)}

        # Codex ve G035 sağlık kontrolüne ve sağlayıcı durum listesine dahil edilmez
        self.assertNotIn("codex_plus", statuses)
        self.assertNotIn("antigravity_g035", statuses)

        # 1) G082: Altyapı HEALTHY ama kota nedeniyle görev alamaz (beklemede)
        self.assertEqual(statuses["antigravity_g082"]["health_status"], "HEALTHY")
        self.assertEqual(statuses["antigravity_g082"]["readiness"], "beklemede")
        self.assertFalse(statuses["antigravity_g082"]["can_accept_tasks"])

        # 2) NVIDIA: Anahtar yok -> UNCONFIGURED ve kullanilamiyor
        self.assertEqual(statuses["nvidia_nim"]["health_status"], "UNCONFIGURED")
        self.assertEqual(statuses["nvidia_nim"]["readiness"], "kullanilamiyor")
        self.assertFalse(statuses["nvidia_nim"]["can_accept_tasks"])

        # 3) Ollama: Altyapı HEALTHY ama manual_only=True verildiğinde otomatik görev alamaz (pasif)
        self.assertEqual(statuses["ollama_local"]["health_status"], "HEALTHY")
        self.assertEqual(statuses["ollama_local"]["readiness"], "pasif")
        self.assertFalse(statuses["ollama_local"]["can_accept_tasks"])

    def test_p51_06_key_rotation_recovers_auth_blocked_on_startup_and_recheck(self) -> None:
        cfg_path = self.base / "providers.toml"
        cfg_path.write_text(
            (STAGING_OR_REPO_ROOT / "config" / "providers.toml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        rt_data = self.base / "rt_data"

        healthy_flag = {"ok": False}

        class _RotatableMock(MockProvider):
            def health_check(self) -> bool:
                return healthy_flag["ok"]

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082"))
        reg.register(_RotatableMock("nvidia_nim"))

        rt = DuruRuntime(
            root=STAGING_OR_REPO_ROOT,
            data_dir=rt_data,
            config_path=cfg_path,
            registry=reg,
            start_worker=False,
            runtime_mode=RuntimeMode.TEST,
        )
        rt.dashboard._requested_port = 0
        rt.mcp_http._requested_port = 0
        rt.orchestrator.circuit_breaker.record_failure(
            "nvidia_nim",
            category=ErrorCategory.AUTH_ERROR,
            message="401 invalid key",
            cooldown_seconds=120,
        )
        self.assertEqual(
            rt.orchestrator.circuit_breaker.get_state("nvidia_nim").status.value,
            "AUTH_BLOCKED",
        )

        # Anahtar yenilendikten sonra runtime başlatıldığında AUTH_BLOCKED otomatik temizlenmeli
        healthy_flag["ok"] = True
        with patch.dict(os.environ, {"NVIDIA_NIM_API_KEY": "nvapi-" "dummyRotatedKey123456"}, clear=False):
            rt.start()
            try:
                self.assertEqual(
                    rt.orchestrator.circuit_breaker.get_state("nvidia_nim").status.value,
                    "HEALTHY",
                )
                # Tekrar AUTH_BLOCKED simüle edip Dashboard /recheck uç noktasını doğrula
                rt.orchestrator.circuit_breaker.record_failure(
                    "nvidia_nim",
                    category=ErrorCategory.AUTH_ERROR,
                    message="401 expired again",
                    cooldown_seconds=120,
                )
                st_code, payload = _dash_req(
                    rt.dashboard.port,
                    "POST",
                    "/api/providers/nvidia_nim/recheck",
                    csrf=rt.dashboard.csrf_token,
                    body_obj={},
                )
                self.assertEqual(st_code, 200)
                self.assertTrue(payload["ok"])
                self.assertTrue(payload["healthy"])
                nv_status = [p for p in payload["providers"] if p["id"] == "nvidia_nim"][0]
                self.assertEqual(nv_status["health_status"], "HEALTHY")
                self.assertEqual(nv_status["readiness"], "hazir")
                self.assertTrue(nv_status["can_accept_tasks"])
                self.assertNotIn("nvapi-" "dummyRotatedKey123456", json.dumps(payload))
            finally:
                rt.stop()

    def test_p51_07_dashboard_exposes_separated_health_readiness_and_nvidia_settings(self) -> None:
        cfg_path = self.base / "providers.toml"
        cfg_path.write_text(
            (STAGING_OR_REPO_ROOT / "config" / "providers.toml").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        cfg = load_config(cfg_path)
        reg = ProviderRegistry.from_config(cfg)
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
        dash = DashboardServer(orch, config_path=cfg_path, host="127.0.0.1", port=0, runtime_mode=RuntimeMode.TEST)
        dash.start()
        try:
            st, ov = _dash_req(dash.port, "GET", "/api/overview")
            self.assertEqual(st, 200)
            settings = ov["settings"]
            self.assertEqual(settings["nvidia_model"], "nvidia/nemotron-3.5-lightning-30b-a3b")
            self.assertEqual(settings["nvidia_max_tool_rounds"], 10)
            self.assertEqual(settings["nvidia_http_max_retries"], 2)
            self.assertFalse(settings["allow_paid"])

            for p in ov["providers"]:
                self.assertIn("health_status", p)
                self.assertIn("health_detail", p)
                self.assertIn("readiness", p)
                self.assertIn("can_accept_tasks", p)
        finally:
            dash.stop()

    def test_p51_08_paid_api_still_blocked_and_audit_active(self) -> None:
        calls = 0

        def transport_402(_method, _url, _headers, _payload, _timeout):
            nonlocal calls
            calls += 1
            return HttpTransportResponse(402, {}, '{"detail":"Payment required"}')

        nim = NvidiaNimAdapter(
            http_max_retries=3,
            transport=transport_402,
            api_key_provider=lambda: "nvapi-" "dummyPaidCheckKey1234",
        )
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=1, max_retries=2),
            ),
        )
        reg = ProviderRegistry()
        reg.register(nim)
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
        tid = orch.submit_task(
            TaskEnvelope(title="402 engeli", goal="Ücretli API çalışmasın", workspace_path=str(self.workspace))
        )
        report = orch.run_task(tid)

        # HTTP 402 asla yeniden denenmemeli (calls == 1) ve güvenli duruş tetiklemeli
        self.assertEqual(calls, 1)
        self.assertEqual(report.status, TaskStatus.HALTED_PAYMENT_REQUIRED)
        events = [e["event"] for e in orch.audit.read_events()]
        self.assertIn("payment_safe_halt", events)


if __name__ == "__main__":
    unittest.main()
