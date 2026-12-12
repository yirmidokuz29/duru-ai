"""Faz 3.4.6.2 Aşama 2.5 — Final Runtime Security Closure TDD Kabul Paketi (8 Test: R04 + R01).

Kapsam:
    R4 (4 test): Dashboard canlı runtime (staging/production) fail-closed zorunlulukları
                 (approval_authority, pin_store_path, geçersiz TrustedApprovalAuthority,
                 gerçek HTTP başlatma engeli ve test modu geriye dönük uyumluluğu).
    R1 (4 test): Antigravity CLI OS izolasyonu doğrulanmadan yürütme engeli,
                 runner çağrısının 0 kalması, NVIDIA/Ollama sürekliliği ve
                 READ_ONLY plan modunun doğrulanmış sınır gerektirmesi.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from duru.core.config import ProviderConfigEntry, SystemConfig
from duru.core.errors import ErrorCategory
from duru.core.models import DuruPaths, PermissionLevel, RuntimeMode, TaskEnvelope
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.process_manager import ProcessResult
from duru.execution.tool_registry import ToolCallContext, create_workspace_tool_gateway
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.skill_approval import DpapiKeyProvider, TrustedApprovalAuthority
from duru.interfaces.dashboard.server import DashboardSecurityConfigError, DashboardServer
from duru.operations.runtime_app import DuruRuntime
from duru.providers.antigravity_cli import AntigravityG082Adapter
from duru.providers.nvidia_nim import HttpTransportResponse, NvidiaNimAdapter
from duru.providers.ollama_local import OLLAMA_DEFAULT_MODEL, OllamaLocalAdapter
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock


class _SpyRunner:
    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def run(
        self,
        command: list[str],
        cwd: Path | None = None,
        env: Any = None,
        timeout_seconds: float | None = None,
    ) -> ProcessResult:
        self.commands.append(list(command))
        return ProcessResult(
            exit_code=0,
            stdout=json.dumps({"response": "ok"}),
            stderr="",
            timed_out=False,
            duration_seconds=0.01,
            pid=9999,
            terminated_cleanly=True,
        )


def _http_post(port: int, path: str, body: dict[str, Any], headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    raw = json.dumps(body).encode("utf-8")
    hdrs = {
        "Host": f"127.0.0.1:{port}",
        "Content-Type": "application/json",
        "Content-Length": str(len(raw)),
        **headers,
    }
    conn.request("POST", path, body=raw, headers=hdrs)
    resp = conn.getresponse()
    txt = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, (json.loads(txt) if txt.strip() else {})


class Phase3462Stage25RuntimeClosureTests(unittest.TestCase):
    """Faz 3.4.6.2 Aşama 2.5 — R4 ve R1 kapanış kabul testleri."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / "hello.txt").write_text("merhaba", encoding="utf-8")
        self.ws_key = workspace_key_for(normalize_path(self.ws))
        self.paths = DuruPaths(self.root / "runtime")
        self.audit = AuditLogger(self.root / "audit.jsonl")
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_orch(self) -> TaskOrchestrator:
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=1, max_retries=0),
            ),
        )
        reg = ProviderRegistry()
        return TaskOrchestrator(
            paths=self.paths,
            config=cfg,
            registry=reg,
            clock=self.clock,
            ai_memory_source=None,
        )

    def _make_authority(self) -> TrustedApprovalAuthority:
        kp = DpapiKeyProvider(self.root / "sec" / "key.dpapi", environment="staging", audit_logger=self.audit)
        return TrustedApprovalAuthority(
            authorized_users=frozenset({"human-owner"}),
            key_provider=kp,
            replay_store_path=self.root / "sec" / "replay.json",
            audit_logger=self.audit,
        )

    # ==================================================================
    # R4 — Dashboard Live Runtime Fail-Closed (4 Test)
    # ==================================================================

    def test_R04_live_runtime_rejects_missing_approval_authority(self) -> None:
        orch = self._make_orch()
        for live_mode in (RuntimeMode.STAGING, RuntimeMode.PRODUCTION):
            with self.assertRaises(DashboardSecurityConfigError):
                DashboardServer(
                    orch,
                    config_path=self.paths.config_file,
                    host="127.0.0.1",
                    port=0,
                    runtime_mode=live_mode,
                    approval_authority=None,
                    pin_store_path=self.root / "sec" / "pins.json",
                )

        # DuruRuntime staging/production modunda TrustedApprovalAuthority oluşturulamıyorsa fail-closed durmalı
        cfg_file = self.root / "providers.toml"
        cfg_file.write_text(
            "[system]\ndashboard_host = '127.0.0.1'\ndashboard_port = 18765\nmcp_host = '127.0.0.1'\nmcp_port = 18766\nallow_paid = false\n",
            encoding="utf-8",
        )
        with self.assertRaises(DashboardSecurityConfigError):
            DuruRuntime(
                root=self.root,
                data_dir=self.root / "rt_live_no_auth",
                config_path=cfg_file,
                runtime_mode=RuntimeMode.STAGING,
                approval_authority=None,
                pin_store_path=self.root / "sec" / "pins.json",
                start_worker=False,
            )

    def test_R04_live_runtime_rejects_missing_pin_store(self) -> None:
        orch = self._make_orch()
        auth = self._make_authority()

        # 1. pin_store_path=None -> kurulumda reddedilir
        with self.assertRaises(DashboardSecurityConfigError):
            DashboardServer(
                orch,
                config_path=self.paths.config_file,
                host="127.0.0.1",
                port=0,
                runtime_mode=RuntimeMode.STAGING,
                approval_authority=auth,
                pin_store_path=None,
            )

        # 2. pin_store_path verilmiş ama hiçbir PIN yapılandırılmamış -> gerçek start() reddedilir, HTTP sunucusu başlamaz!
        pin_path = self.root / "sec" / "empty_pins.json"
        srv = DashboardServer(
            orch,
            config_path=self.paths.config_file,
            host="127.0.0.1",
            port=0,
            runtime_mode=RuntimeMode.PRODUCTION,
            approval_authority=auth,
            pin_store_path=pin_path,
        )
        with self.assertRaises(DashboardSecurityConfigError):
            srv.start()
        self.assertIsNone(srv._httpd)

        # 3. PIN yapılandırıldıktan sonra gerçek HTTP sunucusu başarıyla başlar ve kimlik doğrulaması zorunlu olur
        srv.configure_local_pin("human-owner", "654321")
        srv.start()
        try:
            self.assertIsNotNone(srv._httpd)
            tid = orch.submit_task(TaskEnvelope(title="Live test", goal="Yeni python modül geliştir.", workspace_path=str(self.ws)))
            st, _ = _http_post(
                srv.port,
                f"/api/tasks/{tid}/approve",
                {"expected_task_id": tid, "approved_permissions": ["read_only", "workspace_write"], "confirm_workspace_write": True},
                {"X-Duru-CSRF": srv.csrf_token},
            )
            self.assertEqual(st, 401)
            perms, *_ = orch._resolve_trusted_task_permissions(tid)
            self.assertNotIn(PermissionLevel.WORKSPACE_WRITE, perms)
        finally:
            srv.stop()

    def test_R04_live_runtime_rejects_invalid_trusted_approval_setup(self) -> None:
        orch = self._make_orch()

        class _BrokenAuthority:
            pass

        with self.assertRaises(DashboardSecurityConfigError):
            DashboardServer(
                orch,
                config_path=self.paths.config_file,
                host="127.0.0.1",
                port=0,
                runtime_mode=RuntimeMode.STAGING,
                approval_authority=_BrokenAuthority(),
                pin_store_path=self.root / "sec" / "pins.json",
            )

        # Bozuk / müdahale edilmiş PIN deposu dosyası fail-closed reddedilir
        auth = self._make_authority()
        bad_pin = self.root / "sec" / "tampered_pins.json"
        bad_pin.parent.mkdir(parents=True, exist_ok=True)
        bad_pin.write_text(json.dumps({"schema_version": "1.0", "users": {}, "store_mac": "bad"}), encoding="utf-8")
        with self.assertRaises((DashboardSecurityConfigError, ValueError)):
            DashboardServer(
                orch,
                config_path=self.paths.config_file,
                host="127.0.0.1",
                port=0,
                runtime_mode=RuntimeMode.PRODUCTION,
                approval_authority=auth,
                pin_store_path=bad_pin,
            )

    def test_R04_test_runtime_preserves_isolated_unit_test_compatibility(self) -> None:
        orch = self._make_orch()
        srv = DashboardServer(
            orch,
            config_path=self.paths.config_file,
            host="127.0.0.1",
            port=0,
            runtime_mode=RuntimeMode.TEST,
            approval_authority=None,
        )
        srv.start()
        try:
            env = TaskEnvelope(title="Riskli test", goal="git push çalıştır", workspace_path=str(self.ws))
            tid = orch.submit_task(env, enforce_approval_check=True)
            st, body = _http_post(
                srv.port,
                f"/api/tasks/{tid}/approve",
                {},
                {"X-Duru-CSRF": srv.csrf_token},
            )
            self.assertEqual(st, 200)
            self.assertTrue(body.get("ok"))
            # Test modunda dahi örtük WORKSPACE_WRITE VERİLMEZ!
            perms, *_ = orch._resolve_trusted_task_permissions(tid)
            self.assertNotIn(PermissionLevel.WORKSPACE_WRITE, perms)
            self.assertEqual(perms, frozenset({PermissionLevel.READ_ONLY}))
        finally:
            srv.stop()

    # ==================================================================
    # R1 — Antigravity CLI Execution Restriction (4 Test)
    # ==================================================================

    def test_R01_antigravity_execute_rejected_without_os_isolation(self) -> None:
        runner = _SpyRunner()
        env = TaskEnvelope(title="Agy write", goal="Dosya oluştur", workspace_path=str(self.ws))
        ctx = ToolCallContext(
            task_id=env.task_id,
            workspace_path=str(self.ws.resolve()),
            workspace_key=self.ws_key,
            project_id=None,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
            provider_id="antigravity_g082",
        )
        gw = create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx, audit_logger=self.audit)

        with patch("duru.providers.antigravity_cli.resolve_agy_binary", return_value="C:/fake/agy.exe"):
            # Varsayılan AntigravityG082Adapter: os_isolation_verified=False -> POLICY_BLOCK!
            agy = AntigravityG082Adapter(runner=runner, account_confirmed_by_user=True)
            res = agy.execute(env, None, self.ws, tool_gateway=gw)

        self.assertFalse(res.succeeded)
        self.assertEqual(res.error_category, ErrorCategory.POLICY_BLOCK)
        self.assertIn("OS", res.error_message)
        self.assertEqual(len(runner.commands), 0)
        audit_text = (self.root / "audit.jsonl").read_text(encoding="utf-8")
        self.assertIn("antigravity_cli_execution_blocked", audit_text)

    def test_R01_antigravity_runner_not_started_on_policy_block(self) -> None:
        runner = _SpyRunner()
        env = TaskEnvelope(title="Agy blocked", goal="Çalıştır", workspace_path=str(self.ws))

        with patch("duru.providers.antigravity_cli.resolve_agy_binary", return_value="C:/fake/agy.exe"):
            agy = AntigravityG082Adapter(runner=runner, account_confirmed_by_user=True)
            # 1. Gateway yok
            r1 = agy.execute(env, None, self.ws)
            # 2. WRITE izinli ama OS izolasyonu yok
            ctx_w = ToolCallContext(
                task_id=env.task_id,
                workspace_path=str(self.ws.resolve()),
                workspace_key=self.ws_key,
                project_id=None,
                granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
                provider_id="antigravity_g082",
            )
            r2 = agy.execute(env, None, self.ws, tool_gateway=create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx_w, audit_logger=self.audit))
            # 3. READ_ONLY izinli ama doğrulanmış sınır yok
            ctx_r = ToolCallContext(
                task_id=env.task_id,
                workspace_path=str(self.ws.resolve()),
                workspace_key=self.ws_key,
                project_id=None,
                granted_permissions=frozenset({PermissionLevel.READ_ONLY}),
                provider_id="antigravity_g082",
            )
            r3 = agy.execute(env, None, self.ws, tool_gateway=create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx_r, audit_logger=self.audit))

        for r in (r1, r2, r3):
            self.assertFalse(r.succeeded)
            self.assertEqual(r.error_category, ErrorCategory.POLICY_BLOCK)
        self.assertEqual(len(runner.commands), 0)

    def test_R01_nvidia_and_ollama_remain_available(self) -> None:
        # Antigravity OS izolasyonu olmadığı için POLICY_BLOCK iken NVIDIA NIM ve Ollama merkezi Gateway ile çalışır!
        def nim_read_transport(_m: str, _u: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
            if len(payload["messages"]) == 2:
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
                                                "id": "call_r01_nim",
                                                "type": "function",
                                                "function": {"name": "read_file", "arguments": json.dumps({"path": "hello.txt"})},
                                            }
                                        ],
                                    }
                                }
                            ]
                        }
                    ),
                )
            return HttpTransportResponse(200, {}, json.dumps({"choices": [{"message": {"role": "assistant", "content": "Okundu."}}]}))

        def ollama_read_transport(_m: str, url: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
            if url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            if payload and len(payload.get("messages", [])) == 2:
                return HttpTransportResponse(
                    200,
                    {},
                    json.dumps(
                        {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [{"function": {"name": "read_file", "arguments": {"path": "hello.txt"}}}],
                            },
                            "done": True,
                        }
                    ),
                )
            return HttpTransportResponse(200, {}, json.dumps({"message": {"role": "assistant", "content": "Okundu."}, "done": True}))

        env = TaskEnvelope(title="Okuma", goal="hello.txt oku", workspace_path=str(self.ws))

        ctx_nim = ToolCallContext(
            task_id=env.task_id,
            workspace_path=str(self.ws.resolve()),
            workspace_key=self.ws_key,
            project_id=None,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY}),
            provider_id="nvidia_nim",
        )
        nim = NvidiaNimAdapter(transport=nim_read_transport, api_key_provider=lambda: "nvapi-" "r01TestKey1234567890", http_max_retries=0)
        res_nim = nim.execute(env, None, self.ws, tool_gateway=create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx_nim, audit_logger=self.audit))
        self.assertTrue(res_nim.succeeded)

        ctx_oll = ToolCallContext(
            task_id=env.task_id,
            workspace_path=str(self.ws.resolve()),
            workspace_key=self.ws_key,
            project_id=None,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY}),
            provider_id="ollama_local",
        )
        oll = OllamaLocalAdapter(transport=ollama_read_transport, http_max_retries=0)
        res_oll = oll.execute(env, None, self.ws, tool_gateway=create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx_oll, audit_logger=self.audit))
        self.assertTrue(res_oll.succeeded)

    def test_R01_antigravity_readonly_plan_requires_verified_boundary(self) -> None:
        runner = _SpyRunner()
        env = TaskEnvelope(title="Plan görevi", goal="İncele", workspace_path=str(self.ws))
        ctx_ro = ToolCallContext(
            task_id=env.task_id,
            workspace_path=str(self.ws.resolve()),
            workspace_key=self.ws_key,
            project_id=None,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY}),
            provider_id="antigravity_g082",
        )
        gw_ro = create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx_ro, audit_logger=self.audit)

        with patch("duru.providers.antigravity_cli.resolve_agy_binary", return_value="C:/fake/agy.exe"):
            # 1. Varsayılan (readonly_boundary_verified=False) -> plan modu dahi reddedilir (runner == 0)
            agy_default = AntigravityG082Adapter(runner=runner, account_confirmed_by_user=True, readonly_mode_policy="plan")
            r_blocked = agy_default.execute(env, None, self.ws, tool_gateway=gw_ro)
            self.assertFalse(r_blocked.succeeded)
            self.assertEqual(r_blocked.error_category, ErrorCategory.POLICY_BLOCK)
            self.assertEqual(len(runner.commands), 0)

            # 2. Yalnızca açıkça doğrulanmış sınırla (readonly_boundary_verified=True) plan modu çalışır
            agy_verified = AntigravityG082Adapter(
                runner=runner,
                account_confirmed_by_user=True,
                readonly_mode_policy="plan",
                readonly_boundary_verified=True,
            )
            r_ok = agy_verified.execute(env, None, self.ws, tool_gateway=gw_ro)
            self.assertTrue(r_ok.succeeded)
            self.assertEqual(len(runner.commands), 1)
            self.assertEqual(runner.commands[0][runner.commands[0].index("--mode") + 1], "plan")
            self.assertIn("--disable-slash-commands", runner.commands[0])


if __name__ == "__main__":
    unittest.main()
