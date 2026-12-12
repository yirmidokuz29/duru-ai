"""Faz 4 MCP köprüsü, yerel Türkçe Dashboard ve çalışma zamanı testleri."""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from duru.core.config import load_config
from duru.core.errors import DuplicateTaskExecutionError, ErrorCategory
from duru.core.models import CheckpointRecord, DuruPaths, RuntimeMode, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.operations.runtime_app import DuruRuntime, RuntimeAlreadyRunningError
from duru.interfaces.dashboard.server import DashboardServer
from duru.interfaces.mcp.server import DuruMcpServer, McpHttpServer
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock


def _write_test_toml(path: Path, protected_dirs: list[Path], *, dash_port: int = 0, mcp_port: int = 0) -> None:
    prot_toml = ",\n    ".join(json.dumps(str(p)) for p in protected_dirs)
    # load_config port >= 1 istediği için testte geçici yüksek port veya 8765 yazılır;
    # sunucu nesneleri port=0 ile ephemeral port bağlayabilir.
    p_dash = dash_port if dash_port >= 1 else 18765
    p_mcp = mcp_port if mcp_port >= 1 else 18766
    content = f"""
[system]
dashboard_host = "127.0.0.1"
dashboard_port = {p_dash}
mcp_host = "127.0.0.1"
mcp_port = {p_mcp}
allow_paid = false
auth_error_policy = "safe_halt"
max_total_attempts_per_task = 6
max_handoffs_per_task = 4
lease_ttl_seconds = 120
protected_paths = [
    {prot_toml}
]

[[providers]]
id = "antigravity_g082"
display_name = "Antigravity G082 Pro"
priority = 1
enabled = true
manual_only = false
tos_verified = true
cost_tier = "subscription"

[[providers]]
id = "nvidia_nim"
display_name = "NVIDIA API"
priority = 2
enabled = true
manual_only = false
tos_verified = true
cost_tier = "free_tier"
api_key_env = "NVIDIA_NIM_API_KEY"
rpm_limit = 30
model = "nvidia/nemotron-3.5-lightning-30b-a3b"

[[providers]]
id = "ollama_local"
display_name = "Ollama Yerel Model"
priority = 3
enabled = true
manual_only = false
tos_verified = true
cost_tier = "free_tier"
"""
    path.write_text(content.strip() + "\n", encoding="utf-8")


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body_obj: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = dict(headers or {})
        raw_body = None
        if body_obj is not None:
            raw_body = json.dumps(body_obj).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw_body))
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


class Phase4McpAndDashboardTests(unittest.TestCase):
    """Faz 4 için zorunlu 10 MCP, Dashboard, runtime ve güvenlik testi."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.root = self.base / "duru_root"
        self.root.mkdir(parents=True, exist_ok=True)
        self.workspace = self.base / "sample_ws"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.protected_gemini = self.base / "protected_vault_a"
        self.protected_codex = self.base / "protected_vault_b"
        self.protected_fcc = self.base / "protected_research"
        for d in (self.protected_gemini, self.protected_codex, self.protected_fcc):
            d.mkdir(parents=True, exist_ok=True)

        self.config_path = self.root / "providers.toml"
        _write_test_toml(
            self.config_path,
            [self.protected_gemini, self.protected_codex, self.protected_fcc],
        )
        self.config = load_config(self.config_path)
        self.paths = DuruPaths(self.root)
        self.clock = FakeClock()

        self.p1 = MockProvider(
            "antigravity_g082",
            cost_tier="subscription",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    summary="Adım 1 tamamlandı.",
                    files_to_write={"a.txt": "part1\n"},
                    completed_steps=["step1"],
                    remaining_steps=["step2"],
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="429 quota reached",
                    status_code=429,
                )
            ],
        )
        self.p2 = MockProvider(
            "nvidia_nim",
            cost_tier="free_tier",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Adım 2 tamamlandı.",
                    files_to_write={"b.txt": "part2\n"},
                    completed_steps=["step2"],
                    remaining_steps=[],
                )
            ],
        )
        self.p3 = MockProvider("ollama_local", cost_tier="free_tier", healthy=False)
        self.registry = ProviderRegistry()
        self.registry.register(self.p1)
        self.registry.register(self.p2)
        self.registry.register(self.p3)

        self.orch = TaskOrchestrator(
            paths=self.paths,
            config=self.config,
            registry=self.registry,
            clock=self.clock,
            sleep_fn=self.clock.advance,
        )
        self.mcp_server = DuruMcpServer(self.orch)
        self.mcp_http = McpHttpServer(self.mcp_server, host="127.0.0.1", port=0)
        self.dashboard = DashboardServer(
            self.orch,
            config_path=self.config_path,
            host="127.0.0.1",
            port=0,
            runtime_mode=RuntimeMode.TEST,
        )
        self.mcp_http.start()
        self.dashboard.start()
        self.mcp_token = self.mcp_server.auth_manager.ensure_token()

    def tearDown(self) -> None:
        self.mcp_http.stop()
        self.dashboard.stop()
        self._tmp.cleanup()

    def _mcp_call(self, method: str, params: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        status, _, text = _http_request(
            self.mcp_http.port,
            "POST",
            "/mcp",
            headers={
                "Host": f"127.0.0.1:{self.mcp_http.port}",
                "Authorization": f"Bearer {self.mcp_token}",
            },
            body_obj={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        )
        return status, json.loads(text)

    def test_p4_01_mcp_submit_valid_task(self) -> None:
        st_list, list_resp = self._mcp_call("tools/list")
        self.assertEqual(st_list, 200)
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(
            set(tool_names),
            {
                "submit_task",
                "get_task_status",
                "list_tasks",
                "get_task_result",
                "cancel_task",
                "get_provider_status",
                "get_system_status",
                "get_handoff_history",
            },
        )

        st, resp = self._mcp_call(
            "tools/call",
            {
                "name": "submit_task",
                "arguments": {
                    "title": "MCP görevi",
                    "goal": "a.txt ve b.txt oluştur",
                    "workspace_path": str(self.workspace),
                    "planned_steps": ["step1", "step2"],
                    "dedupe_key": "mcp-1",
                },
            },
        )
        self.assertEqual(st, 200)
        sc = resp["result"]["structuredContent"]
        self.assertTrue(sc["ok"])
        self.assertEqual(sc["status"], TaskStatus.QUEUED.value)
        self.assertFalse(sc["needs_approval"])

        # Yüksek riskli görev kullanıcı onayı (NEEDS_APPROVAL) durumuna alınmalı
        st_risk, resp_risk = self._mcp_call(
            "tools/call",
            {
                "name": "submit_task",
                "arguments": {
                    "title": "Riskli görev",
                    "goal": "Değişiklikleri git push ile gönder",
                    "workspace_path": str(self.workspace),
                },
            },
        )
        self.assertEqual(st_risk, 200)
        sc_risk = resp_risk["result"]["structuredContent"]
        self.assertTrue(sc_risk["needs_approval"])
        self.assertEqual(sc_risk["status"], TaskStatus.NEEDS_APPROVAL.value)

    def test_p4_02_mcp_duplicate_task_blocked(self) -> None:
        args = {
            "title": "Tekil görev",
            "goal": "İki kez girmemeli",
            "workspace_path": str(self.workspace),
            "dedupe_key": "dup-mcp-key",
        }
        _, r1 = self._mcp_call("tools/call", {"name": "submit_task", "arguments": args})
        self.assertTrue(r1["result"]["structuredContent"]["ok"])

        _, r2 = self._mcp_call("tools/call", {"name": "submit_task", "arguments": args})
        self.assertTrue(r2["result"]["isError"])
        self.assertFalse(r2["result"]["structuredContent"]["ok"])

    def test_p4_03_mcp_get_task_status_and_result(self) -> None:
        _, sub = self._mcp_call(
            "tools/call",
            {
                "name": "submit_task",
                "arguments": {
                    "title": "Sorgu görevi",
                    "goal": "a.txt ve b.txt üret",
                    "workspace_path": str(self.workspace),
                    "planned_steps": ["step1", "step2"],
                },
            },
        )
        task_id = sub["result"]["structuredContent"]["task_id"]
        self.orch.run_task(task_id)

        _, st_resp = self._mcp_call("tools/call", {"name": "get_task_status", "arguments": {"task_id": task_id}})
        self.assertEqual(st_resp["result"]["structuredContent"]["status"], TaskStatus.COMPLETED.value)

        _, res_resp = self._mcp_call("tools/call", {"name": "get_task_result", "arguments": {"task_id": task_id}})
        self.assertEqual(res_resp["result"]["structuredContent"]["report"]["final_provider"], "nvidia_nim")

        _, hh_resp = self._mcp_call("tools/call", {"name": "get_handoff_history", "arguments": {"task_id": task_id}})
        self.assertEqual(len(hh_resp["result"]["structuredContent"]["handoffs"]), 1)

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NVIDIA_NIM_API_KEY", None)
            _, prov_resp = self._mcp_call("tools/call", {"name": "get_provider_status", "arguments": {}})
            provs = {p["id"]: p for p in prov_resp["result"]["structuredContent"]["providers"]}
            self.assertEqual(provs["nvidia_nim"]["readiness"], "kullanilamiyor")
            self.assertIn("Bilinmiyor", provs["antigravity_g082"]["quota_status"])
            self.assertNotIn("antigravity_g035", provs)
            self.assertNotIn("codex_plus", provs)

        _, sys_resp = self._mcp_call("tools/call", {"name": "get_system_status", "arguments": {}})
        self.assertEqual(sys_resp["result"]["structuredContent"]["status"], "healthy")

    def test_p4_04_mcp_cancel_task_safely(self) -> None:
        _, sub = self._mcp_call(
            "tools/call",
            {
                "name": "submit_task",
                "arguments": {
                    "title": "İptal edilecek görev",
                    "goal": "Çalışmadan iptal edilsin",
                    "workspace_path": str(self.workspace),
                },
            },
        )
        task_id = sub["result"]["structuredContent"]["task_id"]
        _, cancel_resp = self._mcp_call(
            "tools/call",
            {"name": "cancel_task", "arguments": {"task_id": task_id, "reason": "Test iptali"}},
        )
        self.assertTrue(cancel_resp["result"]["structuredContent"]["ok"])
        self.assertEqual(cancel_resp["result"]["structuredContent"]["status"], TaskStatus.CANCELLED.value)

        with self.assertRaises(DuplicateTaskExecutionError):
            self.orch.run_task(task_id)

    def test_p4_05_unauthorized_client_and_rebinding_csrf_rejected(self) -> None:
        # 1) Token olmadan MCP -> 401
        st_no_auth, _, _ = _http_request(
            self.mcp_http.port,
            "POST",
            "/mcp",
            headers={"Host": f"127.0.0.1:{self.mcp_http.port}"},
            body_obj={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        self.assertEqual(st_no_auth, 401)

        # 2) Yanlış tokenla MCP -> 401
        st_bad_auth, _, _ = _http_request(
            self.mcp_http.port,
            "POST",
            "/mcp",
            headers={
                "Host": f"127.0.0.1:{self.mcp_http.port}",
                "Authorization": "Bearer wrong-token",
            },
            body_obj={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        self.assertEqual(st_bad_auth, 401)

        # 3) DNS rebinding Host: evil.com -> 403 (hem MCP hem Dashboard)
        st_rebind_mcp, _, _ = _http_request(
            self.mcp_http.port,
            "POST",
            "/mcp",
            headers={"Host": "evil.com", "Authorization": f"Bearer {self.mcp_token}"},
            body_obj={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        self.assertEqual(st_rebind_mcp, 403)

        st_rebind_dash, _, _ = _http_request(
            self.dashboard.port,
            "GET",
            "/api/overview",
            headers={"Host": "evil.com"},
        )
        self.assertEqual(st_rebind_dash, 403)

        # 4) Dashboard CSRF eksik POST -> 403
        st_no_csrf, _, _ = _http_request(
            self.dashboard.port,
            "POST",
            "/api/tasks",
            headers={"Host": f"127.0.0.1:{self.dashboard.port}"},
            body_obj={"goal": "x", "workspace_path": str(self.workspace)},
        )
        self.assertEqual(st_no_csrf, 403)

        # 5) İzin listesinde olmayan MCP aracı reddedilmeli
        _, bad_tool_resp = self._mcp_call("tools/call", {"name": "run_shell", "arguments": {"cmd": "dir"}})
        self.assertIn("error", bad_tool_resp)

    def test_p4_06_protected_workspace_access_blocked(self) -> None:
        for forbidden in (self.protected_gemini, self.protected_codex, self.protected_fcc):
            _, resp = self._mcp_call(
                "tools/call",
                {
                    "name": "submit_task",
                    "arguments": {"goal": "Yasak erişim", "workspace_path": str(forbidden)},
                },
            )
            self.assertTrue(resp["result"]["isError"])

        # Junction çalışma alanı engeli
        outside = self.base / "outside_dir"
        outside.mkdir(exist_ok=True)
        junc = self.base / "ws_junction"
        mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(outside)], capture_output=True, text=True)
        if mk.returncode == 0 and junc.exists():
            _, resp_j = self._mcp_call(
                "tools/call",
                {
                    "name": "submit_task",
                    "arguments": {"goal": "Junction dene", "workspace_path": str(junc)},
                },
            )
            self.assertTrue(resp_j["result"]["isError"])

    def test_p4_07_dashboard_create_task_and_sections(self) -> None:
        st_html, hdrs, html = _http_request(
            self.dashboard.port,
            "GET",
            "/",
            headers={"Host": f"127.0.0.1:{self.dashboard.port}"},
        )
        self.assertEqual(st_html, 200)
        self.assertIn("content-security-policy", hdrs)
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        for expected_heading in (
            "1. Genel Durum",
            "2. Yeni Görev Oluşturma",
            "6. Sağlayıcı Durumları",
            "7. Sağlayıcı Önceliği",
            "8. Görev Devir Geçmişi",
            "9. Kota ve Bekleme Süreleri",
            "10. Ortak Proje Hafızası",
            "11. Denetim Kayıtları",
            "12. Sistem Ayarları",
        ):
            self.assertIn(expected_heading, html)

        st_post, _, post_text = _http_request(
            self.dashboard.port,
            "POST",
            "/api/tasks",
            headers={
                "Host": f"127.0.0.1:{self.dashboard.port}",
                "X-Duru-CSRF": self.dashboard.csrf_token,
            },
            body_obj={
                "title": "Dashboard görevi",
                "goal": "Panelden görev oluştur",
                "workspace_path": str(self.workspace),
                "planned_steps": ["step1"],
            },
        )
        self.assertEqual(st_post, 201)
        post_json = json.loads(post_text)
        self.assertTrue(post_json["ok"])

        st_ov, _, ov_text = _http_request(
            self.dashboard.port,
            "GET",
            "/api/overview",
            headers={"Host": f"127.0.0.1:{self.dashboard.port}"},
        )
        self.assertEqual(st_ov, 200)
        ov = json.loads(ov_text)
        self.assertEqual(ov["summary"]["pending"], 1)

    def test_p4_08_dashboard_provider_priority_and_passive_guard(self) -> None:
        # 1) Öncelik sırasını değiştir
        st, _, text = _http_request(
            self.dashboard.port,
            "POST",
            "/api/providers/priority",
            headers={
                "Host": f"127.0.0.1:{self.dashboard.port}",
                "X-Duru-CSRF": self.dashboard.csrf_token,
            },
            body_obj={
                "ordered_ids": ["nvidia_nim", "antigravity_g082", "ollama_local"]
            },
        )
        self.assertEqual(st, 200)
        reloaded = load_config(self.config_path)
        self.assertEqual(
            [p.id for p in reloaded.ordered_providers()],
            ["nvidia_nim", "antigravity_g082", "ollama_local"],
        )

        # 2) Kaldırılmış veya zincir dışı sağlayıcıyı (G035 / Codex) sıralamaya sokma denemesi 400 ile reddedilmeli
        st_forbidden, _, _ = _http_request(
            self.dashboard.port,
            "POST",
            "/api/providers/priority",
            headers={
                "Host": f"127.0.0.1:{self.dashboard.port}",
                "X-Duru-CSRF": self.dashboard.csrf_token,
            },
            body_obj={
                "ordered_ids": ["antigravity_g082", "codex_plus", "nvidia_nim", "ollama_local"]
            },
        )
        self.assertEqual(st_forbidden, 400)

        # 3) Panelden pasif/ücretli sağlayıcı etkinleştirme girişimi 403 ile reddedilmeli
        st_bad, _, _ = _http_request(
            self.dashboard.port,
            "POST",
            "/api/providers/priority",
            headers={
                "Host": f"127.0.0.1:{self.dashboard.port}",
                "X-Duru-CSRF": self.dashboard.csrf_token,
            },
            body_obj={
                "ordered_ids": ["antigravity_g082", "nvidia_nim", "ollama_local"],
                "enabled": True,
            },
        )
        self.assertEqual(st_bad, 403)

    def test_p4_09_runtime_single_instance_and_restart_recovery(self) -> None:
        rt_dir = self.base / "rt_data"
        rt_cfg = self.base / "rt_providers.toml"
        _write_test_toml(
            rt_cfg,
            [self.protected_gemini, self.protected_codex, self.protected_fcc],
        )
        # Port 0 kullanımı için runtime doğrudan config'i yükler; testte boş port ataması için
        # iki runtime'ı aynı data_dir ile test edelim:
        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082"))

        rt1 = DuruRuntime(
            root=self.root,
            data_dir=rt_dir,
            config_path=rt_cfg,
            registry=reg,
            start_worker=False,
            runtime_mode=RuntimeMode.TEST,
        )
        rt1.dashboard._requested_port = 0
        rt1.mcp_http._requested_port = 0
        rt1.start()
        try:
            # İkinci başlatma engellenmeli
            rt_dup = DuruRuntime(
                root=self.root,
                data_dir=rt_dir,
                config_path=rt_cfg,
                registry=reg,
                start_worker=False,
                runtime_mode=RuntimeMode.TEST,
            )
            with self.assertRaises(RuntimeAlreadyRunningError):
                rt_dup.start()

            # Bir görev + checkpoint bırakıp kapanma simüle et
            tid = rt1.orchestrator.submit_task(
                TaskEnvelope(title="Yeniden başlatma görevi", goal="Korunmalı", workspace_path=str(self.workspace))
            )
            rt1.orchestrator.task_store.try_claim_task(
                tid, worker_id="old-worker", lease_ttl_seconds=0, now_ts=1_000_000.0
            )
            rt1.orchestrator.task_store.save_checkpoint(
                CheckpointRecord(
                    task_id=tid,
                    step_index=1,
                    provider_id="antigravity_g082",
                    completed_steps=["adim_1"],
                    remaining_steps=["adim_2"],
                    summary="Kapanma öncesi checkpoint",
                )
            )
        finally:
            rt1.stop()

        # Yeniden başlatmada görev ve checkpoint korunup kurtarılmalı
        rt2 = DuruRuntime(
            root=self.root,
            data_dir=rt_dir,
            config_path=rt_cfg,
            registry=reg,
            start_worker=False,
            runtime_mode=RuntimeMode.TEST,
        )
        rt2.dashboard._requested_port = 0
        rt2.mcp_http._requested_port = 0
        rt2.start()
        try:
            row = rt2.orchestrator.task_store.get_task_row(tid)
            self.assertIsNotNone(row)
            self.assertEqual(row["status"], TaskStatus.RECOVERED_QUEUED.value)
            cp = rt2.orchestrator.task_store.get_latest_checkpoint(tid)
            self.assertIsNotNone(cp)
            self.assertEqual(cp.completed_steps, ["adim_1"])
        finally:
            rt2.stop()

    def test_p4_10_api_keys_never_leak_to_ui_mcp_or_logs(self) -> None:
        dummy_nv = "nvapi-" "dummyPhase4Secret9988776655"
        dummy_mcp = "duru-mcp-dummySecretToken11223344"
        with patch.dict(
            os.environ,
            {"NVIDIA_NIM_API_KEY": dummy_nv, "DURU_MCP_TOKEN": dummy_mcp},
            clear=False,
        ):
            _, _, ov_text = _http_request(
                self.dashboard.port,
                "GET",
                "/api/overview",
                headers={"Host": f"127.0.0.1:{self.dashboard.port}"},
            )
            self.assertNotIn(dummy_nv, ov_text)
            self.assertNotIn(dummy_mcp, ov_text)

            _, _, set_text = _http_request(
                self.dashboard.port,
                "GET",
                "/api/settings",
                headers={"Host": f"127.0.0.1:{self.dashboard.port}"},
            )
            self.assertNotIn(dummy_nv, set_text)
            self.assertNotIn(dummy_mcp, set_text)

            st_mcp, _, mcp_text = _http_request(
                self.mcp_http.port,
                "POST",
                "/mcp",
                headers={
                    "Host": f"127.0.0.1:{self.mcp_http.port}",
                    "Authorization": f"Bearer {dummy_mcp}",
                },
                body_obj={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_provider_status", "arguments": {}}},
            )
            self.assertEqual(st_mcp, 200)
            self.assertNotIn(dummy_nv, mcp_text)
            self.assertNotIn(dummy_mcp, mcp_text)

            audit_text = self.paths.audit_log_path.read_text(encoding="utf-8")
            self.assertNotIn(dummy_nv, audit_text)
            self.assertNotIn(dummy_mcp, audit_text)


if __name__ == "__main__":
    unittest.main()
