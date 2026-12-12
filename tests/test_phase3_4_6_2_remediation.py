"""Faz 3.4.6.2 Aşama 2.4 — Final Security Gap Remediation TDD Test Paketi (13 Test: G01–G13).

Kapsam:
    G1 (G01–G03): Üç AI-Memory kaynağının (birincil, ikincil, kanonik)
                  taşınabilir varsayılan, Enforcer + 2. katman Executor ve boş env koruması.
    G2 (G04–G10): Dashboard POST /api/tasks/<task_id>/approve gerçek HTTP oturum/PIN,
                  CSRF/Origin, kapsam/task_id bağlama ve READ_ONLY yükseltme engeli.
    G3 (G11–G13): Ham `tool_executor` fabrikasının ve provider re-export'unun kaldırılması,
                  `ControlledWorkspaceToolExecutor` sınıfının yalnızca Gateway içinde oluşturulması.
"""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import duru.operations as ops
import duru.providers as providers_pkg
from duru.core.config import ProviderConfigEntry, SystemConfig, load_config
from duru.core.errors import ProtectedPathError
from duru.core.models import DuruPaths, PermissionLevel, TaskEnvelope
from duru.core.protocols import get_factory
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.tool_executor import ControlledWorkspaceToolExecutor
from duru.execution.tool_registry import (
    ToolCallContext,
    ToolPermissionEnforcer,
    WorkspaceToolGateway,
    build_workspace_tool_registry,
    create_workspace_tool_gateway,
)
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import default_critical_protected_paths, normalize_path, workspace_key_for
from duru.governance.skill_approval import DpapiKeyProvider, TrustedApprovalAuthority
from duru.interfaces.dashboard.server import DashboardServer
from duru.providers.ollama_local import OLLAMA_DEFAULT_MODEL, OllamaLocalAdapter
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock

STAGING_ROOT = Path(__file__).resolve().parents[1]


def _http_req(
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs: dict[str, str] = {"Host": f"127.0.0.1:{port}"}
    if headers:
        hdrs.update(headers)
    raw = b""
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(raw))
    conn.request(method, path, body=raw if body is not None else None, headers=hdrs)
    resp = conn.getresponse()
    resp_text = resp.read().decode("utf-8", errors="replace")
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    try:
        parsed = json.loads(resp_text) if resp_text.strip() else {}
    except json.JSONDecodeError:
        parsed = {"raw": resp_text}
    return resp.status, parsed, resp_headers


def _extract_session_cookie(resp_headers: dict[str, str]) -> str:
    sc = resp_headers.get("set-cookie", "")
    return sc.split(";", 1)[0].strip()


class Phase3462Stage24RemediationTests(unittest.TestCase):
    """Faz 3.4.6.2 Aşama 2.4 — G1, G2 ve G3 kapanış kabul testleri."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / "note.txt").write_text("ornek", encoding="utf-8")
        self.ws_key = workspace_key_for(normalize_path(self.ws))
        self.audit = AuditLogger(self.root / "audit.jsonl")
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_dashboard_stack(
        self,
        *,
        with_authority: bool = True,
        write_target: str = "approved_out.txt",
        system_ceiling: frozenset[PermissionLevel] | None = None,
    ) -> tuple[DashboardServer, TaskOrchestrator, TrustedApprovalAuthority | None, dict[str, int]]:
        tool_write_attempts = {"count": 0}

        def ollama_transport(_m: str, url: str, _h: dict[str, str], payload: Any, _t: float) -> Any:
            from duru.providers.nvidia_nim import HttpTransportResponse

            if url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            if payload and len(payload.get("messages", [])) == 2:
                tool_write_attempts["count"] += 1
                return HttpTransportResponse(
                    200,
                    {},
                    json.dumps(
                        {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {"function": {"name": "write_file", "arguments": {"path": write_target, "content": "written_ok"}}}
                                ],
                            },
                            "done": True,
                        }
                    ),
                )
            return HttpTransportResponse(
                200, {}, json.dumps({"message": {"role": "assistant", "content": "Bitti."}, "done": True})
            )

        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=1, max_retries=0, backoff_seconds=0.0),
            ),
        )
        preg = ProviderRegistry()
        preg.register(OllamaLocalAdapter(transport=ollama_transport, http_max_retries=0))

        authority: TrustedApprovalAuthority | None = None
        if with_authority:
            kp = DpapiKeyProvider(self.root / "sec" / "key.dpapi", environment="staging", audit_logger=self.audit)
            authority = TrustedApprovalAuthority(
                authorized_users=frozenset({"human-owner"}),
                key_provider=kp,
                replay_store_path=self.root / "sec" / "replay.json",
                audit_logger=self.audit,
            )

        paths = DuruPaths(self.root / "runtime")
        orch = TaskOrchestrator(
            paths=paths,
            config=cfg,
            registry=preg,
            clock=self.clock,
            ai_memory_source=None,
            approval_authority=authority,
            system_permission_ceiling=system_ceiling,
        )
        srv = DashboardServer(
            orch,
            config_path=paths.config_file,
            host="127.0.0.1",
            port=0,
            approval_authority=authority,
            pin_store_path=self.root / "sec" / "pins.json" if with_authority else None,
        )
        if with_authority:
            srv.configure_local_pin("human-owner", "987654")
        return srv, orch, authority, tool_write_attempts

    def _login(self, srv: DashboardServer, user_id: str = "human-owner", pin: str = "987654") -> str:
        st, body, hdrs = _http_req(
            srv.port,
            "POST",
            "/api/auth/login",
            {"user_id": user_id, "pin": pin},
            {"X-Duru-CSRF": srv.csrf_token},
        )
        self.assertEqual(st, 200, f"Login başarısız: {st} {body}")
        cookie = _extract_session_cookie(hdrs)
        self.assertTrue(cookie.startswith("duru_session="))
        return cookie

    def _make_three_ai_memory_sources(self) -> tuple[Path, Path, Path]:
        sources = (
            self.root / "vaults" / "primary_ai_memory",
            self.root / "vaults" / "secondary_ai_memory",
            self.root / "vaults" / "canonical_ai_memory",
        )
        for p in sources:
            p.mkdir(parents=True, exist_ok=True)
            (p / "README.md").write_text("# Synthetic protected AI-Memory vault\n", encoding="utf-8")
        return sources

    # ==================================================================
    # G1 — AI-Memory Kanonik Kaynak Koruması (Taşınabilir Yapılandırma)
    # ==================================================================

    def test_G01_all_three_ai_memory_sources_are_default_protected(self) -> None:
        three_sources = self._make_three_ai_memory_sources()
        env_sources = os.pathsep.join(str(p) for p in three_sources)
        with patch.dict(os.environ, {"DURU_AI_MEMORY_SOURCES": env_sources}, clear=False):
            defaults = {normalize_path(p) for p in default_critical_protected_paths()}
            for target in three_sources:
                self.assertIn(normalize_path(target), defaults, f"Eksik varsayılan koruma: {target}")

            # config/providers.toml ile tutarlılık
            cfg = load_config(STAGING_ROOT / "config" / "providers.toml")
            cfg_protected = {normalize_path(p) for p in cfg.protected_paths}
            for target in three_sources:
                self.assertIn(normalize_path(target), cfg_protected, f"providers.toml eksik koruma: {target}")

    def test_G02_ai_memory_canonical_is_blocked_by_enforcer_and_executor(self) -> None:
        three_sources = self._make_three_ai_memory_sources()
        canonical = three_sources[2]
        env_sources = os.pathsep.join(str(p) for p in three_sources)

        with patch.dict(os.environ, {"DURU_AI_MEMORY_SOURCES": env_sources}, clear=False):
            # 1. Enforcer: mutlak yol, relative traversal ve doğrudan workspace=canonical durumunda reddeder
            ctx = ToolCallContext(
                task_id="task-g02",
                workspace_path=str(self.ws.resolve()),
                workspace_key=self.ws_key,
                project_id=None,
                granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
                provider_id="nvidia_nim",
                protected_paths=(),
            )
            gw = create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx, audit_logger=self.audit)
            assert gw.executor is not None
            self.assertEqual(gw.effective_protected_paths, gw.executor.protected_paths)
            for p in three_sources:
                self.assertIn(normalize_path(p), gw.effective_protected_paths)
                self.assertIn(normalize_path(p), gw.executor.protected_paths)

            # Mutlak yol & traversal denemeleri reddedilir
            for target in three_sources:
                r_abs = json.loads(gw.execute_tool_call("read_file", {"path": str(target / "README.md")}))
                w_abs = json.loads(gw.execute_tool_call("write_file", {"path": str(target / "hack.txt"), "content": "x"}))
                l_abs = json.loads(gw.execute_tool_call("list_files", {"subdir": str(target)}))
                self.assertFalse(r_abs["ok"])
                self.assertFalse(w_abs["ok"])
                self.assertFalse(l_abs["ok"])

            # Gerçek Windows NTFS junction ile kanonik AI-Memory hedefine çıkış engellenir
            if sys.platform == "win32" and canonical.exists():
                junc = self.ws / "junc_ai_mem"
                mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(canonical)], capture_output=True, text=True)
                self.assertEqual(mk.returncode, 0, f"Junction oluşturulamadı: {mk.stdout} {mk.stderr}")
                try:
                    r_j = json.loads(gw.execute_tool_call("list_files", {"subdir": "junc_ai_mem"}))
                    w_j = json.loads(gw.execute_tool_call("write_file", {"path": "junc_ai_mem/hack.txt", "content": "no"}))
                    self.assertFalse(r_j["ok"])
                    self.assertFalse(w_j["ok"])
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(junc)], capture_output=True)

            # 2. Enforcer & 2. katman Executor doğrudan kanonik kaynak üzerinde de reddeder (hiçbir dosya yazmaz)
            ctx_on_canon = ToolCallContext(
                task_id="task-g02-canon",
                workspace_path=str(canonical),
                workspace_key=workspace_key_for(normalize_path(canonical)),
                project_id=None,
                granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
                provider_id="nvidia_nim",
                protected_paths=(),
            )
            gw_canon = create_workspace_tool_gateway(workspace_dir=canonical, context=ctx_on_canon, audit_logger=self.audit)
            res_canon_w = json.loads(gw_canon.execute_tool_call("write_file", {"path": "NEVER_WRITE.txt", "content": "bad"}))
            self.assertFalse(res_canon_w["ok"])
            self.assertIn("protected_path_violation", res_canon_w["violations"])

            direct_exec = ControlledWorkspaceToolExecutor(canonical)
            for target in three_sources:
                with self.assertRaises(ProtectedPathError):
                    direct_exec._assert_not_protected(target / "NEVER_WRITE.txt")

    def test_G03_ai_memory_protection_survives_missing_environment_variable(self) -> None:
        three_sources = self._make_three_ai_memory_sources()
        # DURU_AI_MEMORY_ROOT tanımlı olmasa bile yerel system.local.toml + DPAPI kökü korunur
        local_proj = self.root / "local_project"
        (local_proj / "config").mkdir(parents=True, exist_ok=True)
        sources_toml = ", ".join(json.dumps(str(p)) for p in three_sources)
        (local_proj / "config" / "system.local.toml").write_text(
            f"[paths]\nai_memory_sources = [{sources_toml}]\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {"DURU_PROJECT_ROOT": str(local_proj)}, clear=False):
            os.environ.pop("DURU_AI_MEMORY_ROOT", None)
            os.environ.pop("DURU_AI_MEMORY_SOURCES", None)
            defaults = {normalize_path(p) for p in default_critical_protected_paths()}
            for target in three_sources:
                self.assertIn(normalize_path(target), defaults)

            ctx = ToolCallContext(
                task_id="task-g03",
                workspace_path=str(self.ws.resolve()),
                workspace_key=self.ws_key,
                project_id=None,
                granted_permissions=frozenset({PermissionLevel.READ_ONLY}),
                provider_id="ollama_local",
                protected_paths=(),
            )
            gw = create_workspace_tool_gateway(workspace_dir=self.ws, context=ctx)
            assert gw.executor is not None
            for target in three_sources:
                self.assertIn(normalize_path(target), gw.effective_protected_paths)
                self.assertIn(normalize_path(target), gw.executor.protected_paths)

    # ==================================================================
    # G2 — Dashboard Task Approval Authentication & Scope Security
    # ==================================================================

    def test_G04_task_approval_requires_authenticated_dashboard_session(self) -> None:
        srv, orch, _, _ = self._make_dashboard_stack(with_authority=True)
        srv.start()
        try:
            env = TaskEnvelope(title="Kodlama görevi", goal="Yeni python fonksiyon geliştir.", workspace_path=str(self.ws))
            tid = orch.submit_task(env)

            with patch.object(orch, "approve_task", wraps=orch.approve_task) as spy_appr:
                st, body, _ = _http_req(
                    srv.port,
                    "POST",
                    f"/api/tasks/{tid}/approve",
                    {"expected_task_id": tid, "approved_permissions": ["read_only"]},
                    {"X-Duru-CSRF": srv.csrf_token},
                )
                self.assertEqual(st, 401)
                self.assertFalse(body.get("ok", True))
                self.assertEqual(spy_appr.call_count, 0)
        finally:
            srv.stop()

    def test_G05_task_approval_rejects_missing_or_invalid_session(self) -> None:
        srv, orch, _, _ = self._make_dashboard_stack(with_authority=True)
        srv.start()
        try:
            env = TaskEnvelope(title="Kodlama görevi", goal="Yeni python modül geliştir.", workspace_path=str(self.ws))
            tid = orch.submit_task(env)

            # Sahte oturum cookie'si -> 401
            st_fake, body_fake, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid}/approve",
                {"expected_task_id": tid, "approved_permissions": ["read_only", "workspace_write"], "confirm_workspace_write": True},
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": "duru_session=forged-session-id-999"},
            )
            self.assertEqual(st_fake, 401)
            self.assertFalse(body_fake.get("ok", True))

            # Oturum açıp logout sonrası geçersizleşmiş cookie -> 401
            cookie = self._login(srv)
            st_lo, _, _ = _http_req(srv.port, "POST", "/api/auth/logout", {}, {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie})
            self.assertEqual(st_lo, 200)
            st_after, _, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid}/approve",
                {"expected_task_id": tid, "approved_permissions": ["read_only"]},
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
            )
            self.assertEqual(st_after, 401)
        finally:
            srv.stop()

    def test_G06_task_approval_requires_valid_csrf_and_origin(self) -> None:
        srv, orch, _, _ = self._make_dashboard_stack(with_authority=True)
        srv.start()
        try:
            env = TaskEnvelope(title="Kodlama", goal="Yeni python fonksiyon geliştir.", workspace_path=str(self.ws))
            tid = orch.submit_task(env)
            cookie = self._login(srv)

            # Geçersiz CSRF -> 403
            st_csrf, _, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid}/approve",
                {"expected_task_id": tid, "approved_permissions": ["read_only"]},
                {"X-Duru-CSRF": "wrong-csrf-token", "Cookie": cookie},
            )
            self.assertEqual(st_csrf, 403)

            # Harici Origin -> 403
            st_orig, _, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid}/approve",
                {"expected_task_id": tid, "approved_permissions": ["read_only"]},
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie, "Origin": "https://evil.example.com"},
            )
            self.assertEqual(st_orig, 403)
        finally:
            srv.stop()

    def test_G07_unauthenticated_task_approval_zero_write_permission(self) -> None:
        srv, orch, _, _ = self._make_dashboard_stack(with_authority=True, write_target="unauth_should_not_exist.txt")
        srv.start()
        try:
            env = TaskEnvelope(
                title="Kodlama yazma testi",
                goal="Yeni python fonksiyon geliştir ve birim testi uygula.",
                workspace_path=str(self.ws),
                acceptance_criteria=["dosya oluşturuldu"],
            )
            tid = orch.submit_task(env)

            # Kimlik doğrulamasız onay girişimi reddedilir (401)
            st, _, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid}/approve",
                {"expected_task_id": tid, "approved_permissions": ["read_only", "workspace_write"], "confirm_workspace_write": True},
                {"X-Duru-CSRF": srv.csrf_token},
            )
            self.assertEqual(st, 401)

            # Görev çalıştırıldığında WORKSPACE_WRITE verilmemiş olmalı ve dosya OLUŞMAMALI (0 yan etki)
            orch.run_task(tid)
            perms, *_ = orch._resolve_trusted_task_permissions(tid)
            self.assertNotIn(PermissionLevel.WORKSPACE_WRITE, perms)
            self.assertFalse((self.ws / "unauth_should_not_exist.txt").exists())
        finally:
            srv.stop()

    def test_G08_task_approval_is_bound_to_exact_task_and_scope(self) -> None:
        srv, orch, _, _ = self._make_dashboard_stack(
            with_authority=True,
            write_target="scoped_out.txt",
            system_ceiling=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        srv.start()
        try:
            cookie = self._login(srv)
            tid_a = orch.submit_task(TaskEnvelope(title="Görev A", goal="Yeni python modül geliştir.", workspace_path=str(self.ws)))
            tid_b = orch.submit_task(TaskEnvelope(title="Görev B", goal="Yeni python modül geliştir.", workspace_path=str(self.ws)))

            # 1. expected_task_id uyuşmazlığı -> 409 (onay başka task_id için kullanılamaz)
            st_mismatch, _, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid_a}/approve",
                {"expected_task_id": tid_b, "approved_permissions": ["read_only", "workspace_write"], "confirm_workspace_write": True},
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
            )
            self.assertEqual(st_mismatch, 409)

            # 2. confirm_workspace_write olmadan WORKSPACE_WRITE isteği -> 400
            st_noconf, _, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid_a}/approve",
                {"expected_task_id": tid_a, "approved_permissions": ["read_only", "workspace_write"]},
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
            )
            self.assertEqual(st_noconf, 400)

            # 3. tid_a için açık onay ver -> tid_a WORKSPACE_WRITE alır, tid_b ASLA almaz!
            #    Ayrıca SUBPROCESS_BOUNDED sistem tavanını aşamaz!
            st_ok, body_ok, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid_a}/approve",
                {
                    "expected_task_id": tid_a,
                    "approved_permissions": ["read_only", "workspace_write", "subprocess_bounded"],
                    "confirm_workspace_write": True,
                },
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
            )
            self.assertEqual(st_ok, 200, f"Onay başarısız: {body_ok}")
            perms_a, *_ = orch._resolve_trusted_task_permissions(tid_a)
            perms_b, *_ = orch._resolve_trusted_task_permissions(tid_b)
            self.assertIn(PermissionLevel.WORKSPACE_WRITE, perms_a)
            self.assertNotIn(PermissionLevel.SUBPROCESS_BOUNDED, perms_a)  # Sistem tavanını aşamaz
            self.assertEqual(perms_b, frozenset({PermissionLevel.READ_ONLY}))  # tid_b etkilenmez
        finally:
            srv.stop()

    def test_G09_read_only_task_approval_cannot_escalate_to_write(self) -> None:
        srv, orch, _, _ = self._make_dashboard_stack(with_authority=True, write_target="ro_escalate_blocked.txt")
        srv.start()
        try:
            cookie = self._login(srv)
            # ANALYSIS görevi (READ_ONLY kategori)
            env = TaskEnvelope(
                title="Analiz görevi",
                goal="Mevcut log kayıtlarını incele ve karşılaştır.",
                workspace_path=str(self.ws),
                acceptance_criteria=["analiz hazır"],
            )
            tid = orch.submit_task(env)

            # 1. READ_ONLY kapsamla onay -> WORKSPACE_WRITE verilmez
            st1, _, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid}/approve",
                {"expected_task_id": tid, "approved_permissions": ["read_only"]},
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
            )
            self.assertEqual(st1, 200)

            # 2. Görev çalıştırıldığında ANALYSIS kategorisi READ_ONLY'de kalır; dosya OLUŞMAZ
            orch.run_task(tid)
            perms, *_ = orch._resolve_trusted_task_permissions(tid)
            self.assertEqual(perms, frozenset({PermissionLevel.READ_ONLY}))
            self.assertFalse((self.ws / "ro_escalate_blocked.txt").exists())
        finally:
            srv.stop()

    def test_G10_authenticated_explicit_write_approval_works(self) -> None:
        srv, orch, _, _ = self._make_dashboard_stack(with_authority=True, write_target="explicit_approved.txt")
        srv.start()
        try:
            cookie = self._login(srv)
            env = TaskEnvelope(
                title="Onaylı kodlama görevi",
                goal="Yeni python fonksiyon geliştir ve birim testi uygula.",
                workspace_path=str(self.ws),
                acceptance_criteria=["explicit_approved.txt oluşturuldu"],
                metadata={"expected_files": ["explicit_approved.txt"]},
            )
            tid = orch.submit_task(env)

            st, body, _ = _http_req(
                srv.port,
                "POST",
                f"/api/tasks/{tid}/approve",
                {
                    "expected_task_id": tid,
                    "approved_permissions": ["read_only", "workspace_write"],
                    "confirm_workspace_write": True,
                },
                {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
            )
            self.assertEqual(st, 200, f"Açık onay başarısız: {body}")
            self.assertIn("workspace_write", body.get("granted_permissions", []))

            orch.run_task(tid)
            self.assertTrue((self.ws / "explicit_approved.txt").is_file())
            self.assertEqual((self.ws / "explicit_approved.txt").read_text(encoding="utf-8"), "written_ok")
        finally:
            srv.stop()

    # ==================================================================
    # G3 — Raw tool_executor Fabrikasının Kaldırılması
    # ==================================================================

    def test_G11_raw_tool_executor_factory_is_not_registered(self) -> None:
        ops.bootstrap()
        ops.bootstrap()
        with self.assertRaises(RuntimeError):
            get_factory("tool_executor")
        # Merkezi tool_gateway kaydı çalışmaya devam eder
        self.assertIs(get_factory("tool_gateway"), create_workspace_tool_gateway)

    def test_G12_controlled_executor_is_only_constructed_inside_gateway(self) -> None:
        src_root = STAGING_ROOT / "src" / "duru"
        constructions: list[str] = []
        raw_factory_refs: list[str] = []
        for py_file in sorted(src_root.rglob("*.py")):
            rel = py_file.relative_to(STAGING_ROOT).as_posix()
            text = py_file.read_text(encoding="utf-8")
            if 'register_factory("tool_executor"' in text or 'get_factory("tool_executor")' in text:
                raw_factory_refs.append(rel)
            if "ControlledWorkspaceToolExecutor(" in text:
                constructions.append(rel)

        self.assertEqual(raw_factory_refs, [], f"Ham tool_executor fabrika kalıntısı bulundu: {raw_factory_refs}")
        self.assertEqual(
            constructions,
            ["src/duru/execution/tool_registry.py"],
            f"ControlledWorkspaceToolExecutor yalnızca tool_registry.py (Gateway) içinde oluşturulmalıdır: {constructions}",
        )

    def test_G13_provider_package_does_not_export_raw_executor(self) -> None:
        self.assertNotIn("ControlledWorkspaceToolExecutor", getattr(providers_pkg, "__all__", []))
        self.assertFalse(hasattr(providers_pkg, "ControlledWorkspaceToolExecutor"))


if __name__ == "__main__":
    unittest.main()
