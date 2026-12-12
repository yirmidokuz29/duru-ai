"""Faz 5.3 OllamaLocalAdapter birim, entegrasyon, güvenlik ve devir testleri."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from duru.core.config import ConfigValidationError, ProviderConfigEntry, SystemConfig, load_config
from duru.core.errors import ErrorCategory
from duru.core.models import DuruPaths, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.nvidia_nim import HttpTransportResponse
from duru.providers.ollama_local import (
    OLLAMA_DEFAULT_BASE_URL,
    OLLAMA_DEFAULT_MODEL,
    OllamaLocalAdapter,
    validate_ollama_base_url,
)
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock

STAGING_ROOT = Path(__file__).resolve().parents[1]


def _make_envelope(workspace: Path, *, title: str = "Ollama test görevi", prompt: str = "Merhaba") -> TaskEnvelope:
    return TaskEnvelope(
        title=title,
        goal=prompt,
        workspace_path=str(workspace),
        planned_steps=["Görevi yerel modelle tamamla"],
    )


class OllamaLocalAdapterUnitTests(unittest.TestCase):
    """OllamaLocalAdapter sözleşme, güvenlik, hata sınıflandırma ve araç sınırları."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.workspace = self.base / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_staging_config_order_and_limits(self) -> None:
        cfg = load_config(STAGING_ROOT / "config" / "providers.toml")
        active_ids = [
            p.id for p in cfg.ordered_providers() if p.is_auto_eligible(allow_paid=cfg.allow_paid)
        ]
        self.assertEqual(active_ids, ["antigravity_g082", "nvidia_nim", "ollama_local"])
        self.assertEqual(cfg.max_total_attempts_per_task, 7)
        self.assertEqual(cfg.max_handoffs_per_task, 3)
        self.assertFalse(cfg.allow_paid)

        ollama_cfg = cfg.get_provider("ollama_local")
        self.assertIsNotNone(ollama_cfg)
        assert ollama_cfg is not None
        self.assertEqual(ollama_cfg.base_url, OLLAMA_DEFAULT_BASE_URL)
        self.assertEqual(ollama_cfg.model, OLLAMA_DEFAULT_MODEL)
        self.assertTrue(ollama_cfg.is_auto_eligible(allow_paid=False))

        reg = ProviderRegistry.from_config(cfg)
        self.assertIn("ollama_local", reg.registered_ids())

    def test_02_localhost_only_security(self) -> None:
        self.assertEqual(validate_ollama_base_url("http://127.0.0.1:11434/"), "http://127.0.0.1:11434")
        self.assertEqual(validate_ollama_base_url("http://localhost:11434"), "http://localhost:11434")
        for bad_url in (
            "http://0.0.0.0:11434",
            "http://192.168.1.50:11434",
            "https://api.example.com",
            "ftp://127.0.0.1:11434",
        ):
            with self.assertRaises(ConfigValidationError):
                OllamaLocalAdapter(base_url=bad_url)

    def test_03_health_check_and_model_presence(self) -> None:
        def transport(method: str, url: str, _headers: dict[str, str], _payload: Any, _timeout: float) -> HttpTransportResponse:
            self.assertEqual(method, "GET")
            self.assertTrue(url.endswith("/api/tags"))
            return HttpTransportResponse(
                status_code=200,
                headers={},
                body_text=json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}),
            )

        adapter = OllamaLocalAdapter(transport=transport)
        self.assertTrue(adapter.health_check())
        ok, err = adapter.is_model_available()
        self.assertTrue(ok)
        self.assertEqual(err, "")

    def test_04_model_not_found_in_tags_and_chat(self) -> None:
        def transport_tags(_m: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": "other:latest"}]}))
            return HttpTransportResponse(404, {}, json.dumps({"error": "model 'qwen3:missing' not found"}))

        adapter = OllamaLocalAdapter(model="qwen3:missing", transport=transport_tags)
        self.assertFalse(adapter.health_check())
        res = adapter.execute(_make_envelope(self.workspace), None, self.workspace)
        self.assertFalse(res.succeeded)
        self.assertEqual(res.error_category, ErrorCategory.RUNTIME_ERROR)
        self.assertEqual(res.status_code, 404)

    def test_05_timeout_classification(self) -> None:
        def transport(_m: str, _u: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            return HttpTransportResponse(408, {}, "timed out while waiting for Ollama")

        adapter = OllamaLocalAdapter(transport=transport)
        res = adapter.execute(_make_envelope(self.workspace), None, self.workspace)
        self.assertFalse(res.succeeded)
        self.assertEqual(res.error_category, ErrorCategory.TIMEOUT_ERROR)

    def test_06_service_down_classification(self) -> None:
        def transport(_m: str, _u: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            return HttpTransportResponse(503, {}, "[WinError 10061] Connection refused")

        adapter = OllamaLocalAdapter(transport=transport)
        self.assertFalse(adapter.health_check())
        res = adapter.execute(_make_envelope(self.workspace), None, self.workspace)
        self.assertFalse(res.succeeded)
        self.assertEqual(res.error_category, ErrorCategory.CONNECTION_ERROR)

    def test_07_malformed_response_classification(self) -> None:
        def transport(_m: str, _u: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            return HttpTransportResponse(200, {}, "{not-valid-json")

        adapter = OllamaLocalAdapter(transport=transport)
        res = adapter.execute(_make_envelope(self.workspace), None, self.workspace)
        self.assertFalse(res.succeeded)
        self.assertEqual(res.error_category, ErrorCategory.RUNTIME_ERROR)
        self.assertIn("ayrıştırılamadı", res.error_message)

    def test_08_successful_task_with_controlled_tools_and_boundaries(self) -> None:
        calls: list[dict[str, Any]] = []

        def transport(_m: str, url: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
            calls.append(payload)
            if len(calls) == 1:
                return HttpTransportResponse(
                    200,
                    {},
                    json.dumps({
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {"function": {"name": "run_shell", "arguments": {"cmd": "whoami"}}},
                                {"function": {"name": "write_file", "arguments": {"path": "../escape.txt", "content": "bad"}}},
                                {"function": {"name": "write_file", "arguments": {"path": "ok.txt", "content": "merhaba"}}},
                            ],
                        },
                        "done": True,
                    }),
                )
            return HttpTransportResponse(
                200,
                {},
                json.dumps({
                    "message": {
                        "role": "assistant",
                        "content": "Dosya güvenli şekilde yazıldı.",
                    },
                    "done": True,
                }),
            )

        from duru.core.models import PermissionLevel
        from duru.execution.tool_registry import ToolCallContext, create_workspace_tool_gateway
        from duru.governance.path_guard import normalize_path, workspace_key_for

        adapter = OllamaLocalAdapter(transport=transport)
        env = _make_envelope(self.workspace)
        ctx = ToolCallContext(
            task_id=env.task_id,
            workspace_path=str(self.workspace.resolve()),
            workspace_key=workspace_key_for(normalize_path(self.workspace)),
            project_id=None,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
            provider_id=adapter.provider_id,
        )
        gateway = create_workspace_tool_gateway(workspace_dir=self.workspace, context=ctx)
        res = adapter.execute(env, None, self.workspace, tool_gateway=gateway)
        self.assertTrue(res.succeeded)
        self.assertEqual(res.touched_files, ["ok.txt"])
        self.assertTrue((self.workspace / "ok.txt").is_file())
        self.assertFalse((self.base / "escape.txt").exists())

        # İkinci turda tool sonuçlarının engelleri modele bildirdiğini doğrula
        tool_msgs = [m for m in calls[1]["messages"] if m.get("role") == "tool"]
        self.assertEqual(len(tool_msgs), 3)
        self.assertFalse(json.loads(tool_msgs[0]["content"])["ok"])
        self.assertFalse(json.loads(tool_msgs[1]["content"])["ok"])
        self.assertTrue(json.loads(tool_msgs[2]["content"])["ok"])

    def test_09_secret_redaction_in_error_output(self) -> None:
        def transport(_m: str, _u: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            return HttpTransportResponse(500, {}, "hata: nvapi-1234567890abcdef1234567890abcdef")

        adapter = OllamaLocalAdapter(transport=transport)
        res = adapter.execute(_make_envelope(self.workspace), None, self.workspace)
        self.assertFalse(res.succeeded)
        self.assertNotIn("nvapi-1234567890abcdef1234567890abcdef", res.error_message)
        self.assertNotIn("nvapi-1234567890abcdef1234567890abcdef", res.raw_output)


class OllamaChainAndHandoffTests(unittest.TestCase):
    """G082 -> NVIDIA NIM -> Ollama devir, güvenli duruş ve AI-Memory V2 doğrulaması."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.paths = DuruPaths(self.base / "runtime_state")
        self.workspace = self.base / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _config(self) -> SystemConfig:
        return SystemConfig(
            dashboard_host="127.0.0.1",
            dashboard_port=8765,
            allow_paid=False,
            auth_error_policy="safe_halt",
            max_total_attempts_per_task=7,
            max_handoffs_per_task=3,
            lease_ttl_seconds=60,
            providers=(
                ProviderConfigEntry(
                    id="antigravity_g082",
                    display_name="Antigravity G082 Pro",
                    priority=1,
                    cost_tier="subscription",
                    max_retries=1,
                    backoff_seconds=0.0,
                ),
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="NVIDIA API",
                    priority=2,
                    cost_tier="free_tier",
                    max_retries=2,
                    backoff_seconds=0.0,
                ),
                ProviderConfigEntry(
                    id="ollama_local",
                    display_name="Ollama Yerel Model",
                    priority=3,
                    cost_tier="free_tier",
                    max_retries=1,
                    backoff_seconds=0.0,
                ),
            ),
        )

    def test_10_two_normal_handoffs_g082_to_nvidia_to_ollama(self) -> None:
        """Normal zincirde 2 devir: G082 (kota) -> NVIDIA NIM (kota) -> Ollama (başarılı)."""
        def ollama_transport(_m: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            return HttpTransportResponse(
                200,
                {},
                json.dumps({"message": {"role": "assistant", "content": "Ollama görevi devralıp tamamladı."}, "done": True}),
            )

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[ScriptedAction(succeeded=False, error_category=ErrorCategory.QUOTA_ERROR, error_message="G082 quota")]))
        reg.register(MockProvider("nvidia_nim", actions=[ScriptedAction(succeeded=False, error_category=ErrorCategory.QUOTA_ERROR, error_message="NVIDIA 429")]))
        reg.register(OllamaLocalAdapter(transport=ollama_transport))

        orch = TaskOrchestrator(paths=self.paths, config=self._config(), registry=reg, clock=self.clock)
        env = _make_envelope(self.workspace, title="Zincir devir testi")
        tid = orch.submit_task(env)
        rec = orch.run_task(tid)

        self.assertEqual(rec.status, TaskStatus.COMPLETED)
        self.assertEqual(rec.final_provider, "ollama_local")
        self.assertEqual(rec.handoff_count, 2)
        self.assertEqual(len(rec.provider_attempts), 3)

    def test_11_safe_halt_when_ollama_also_fails(self) -> None:
        """G082 + NVIDIA + Ollama başarısız olduğunda güvenli duruş ve <=7 deneme."""
        def ollama_down(_m: str, _u: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            return HttpTransportResponse(503, {}, "Connection refused")

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.TIMEOUT_ERROR, error_message="t1"),
            ScriptedAction(succeeded=False, error_category=ErrorCategory.TIMEOUT_ERROR, error_message="t2"),
        ]))
        reg.register(MockProvider("nvidia_nim", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="c1"),
            ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="c2"),
            ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="c3"),
        ]))
        reg.register(OllamaLocalAdapter(transport=ollama_down))

        orch = TaskOrchestrator(paths=self.paths, config=self._config(), registry=reg, clock=self.clock)
        env = _make_envelope(self.workspace, title="Tüm sağlayıcılar başarısız")
        tid = orch.submit_task(env)
        rec = orch.run_task(tid)

        self.assertEqual(rec.status, TaskStatus.FAILED_NO_PROVIDER)
        self.assertLessEqual(len(rec.provider_attempts), 7)
        self.assertLessEqual(rec.handoff_count, 3)


class OllamaLiveSmokeTests(unittest.TestCase):
    """Yerel Ollama servisi ayaktaysa gerçek sağlık kontrolü ve Türkçe sohbet doğrulaması."""

    def test_12_live_health_and_turkish_chat(self) -> None:
        adapter = OllamaLocalAdapter(timeout_seconds=60, max_tokens=128, num_ctx=4096)
        if not adapter.health_check():
            self.skipTest("Yerel Ollama servisi veya qwen3:4b-instruct-2507-q4_K_M modeli erişilebilir değil.")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            env = _make_envelope(
                ws,
                title="Canlı Türkçe sohbet testi",
                prompt="Sadece tek cümleyle Türkçe olarak 'Merhaba, Duru.ai yerel Ollama bağlantısı çalışıyor.' yaz. Hiçbir araç çağırma.",
            )
            res = adapter.execute(env, None, ws)
            self.assertTrue(res.succeeded, msg=f"Canlı Ollama başarısız: {res.error_message}")
            self.assertTrue(bool(res.summary.strip()))


if __name__ == "__main__":
    unittest.main()
