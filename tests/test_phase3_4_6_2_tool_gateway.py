"""Faz 3.4.6.2 — Tool Permission Enforcement & Central ToolGateway TDD Kabul Paketi.

Kapsam:
    A. Yetkilendirme (read_file, write_file, unregistered, disabled, provider_id,
       workspace_key, geçersiz kullanıcı onayı, argümanlardan yetki yükseltme engeli)
    B. Path güvenliği (workspace dışı, protected_paths, list_files.subdir, symlink/traversal)
    C. Skill güvenliği (Skill izin kesişimi, REVOKED Skill anlık engeli, eski approval_ref)
    D. Authorization güvenliği (tek kullanımlık auth_id, eşzamanlı atomik tüketim, fail-closed)
    E. Provider & Composition Root güvenliği (NVIDIA NIM, Ollama, Antigravity G082,
       Gateway zorunluluğu, doğrudan executor bypass yokluğu, TaskOrchestrator entegrasyonu)
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import duru.operations as ops
from duru.core.config import ProviderConfigEntry, SystemConfig
from duru.core.errors import ErrorCategory, ProtectedPathError, WorkspaceBoundaryError
from duru.core.models import DuruPaths, PermissionLevel, TaskEnvelope
from duru.core.protocols import ToolGatewayProtocol, get_factory
from duru.core.skill_models import build_manifest_from_dict, parse_manifest_json
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.process_manager import ProcessResult
from duru.execution.tool_executor import ControlledWorkspaceToolExecutor
from duru.execution.tool_registry import (
    RegisteredToolSpec,
    ToolAuthorizationResult,
    ToolCallContext,
    ToolPermissionEnforcer,
    ToolPermissionError,
    ToolRegistry,
    WorkspaceToolGateway,
    build_workspace_tool_registry,
    create_workspace_tool_gateway,
)
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import (
    default_critical_protected_paths,
    normalize_path,
    workspace_key_for,
)
from duru.governance.skill_approval import DpapiKeyProvider, TrustedApprovalAuthority
from duru.governance.skill_security_gate import SECURITY_POLICY_VERSION, SkillSecurityGate
from duru.intelligence.skill_package import SkillPackageValidator
from duru.intelligence.skill_registry import SkillRegistry
from duru.providers.antigravity_cli import AntigravityG082Adapter
from duru.providers.nvidia_nim import HttpTransportResponse, NvidiaNimAdapter
from duru.providers.ollama_local import OllamaLocalAdapter
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock
from tests.test_phase3_4_1_skill_package_standard import _create_synthetic_package


class _SpyWorkspaceExecutor(ControlledWorkspaceToolExecutor):
    """Gerçek yürütücüye kaç kez ulaşıldığını kanıtlayan casus alt sınıf."""

    def __init__(self, workspace_dir: Path, *, protected_paths: tuple[Path, ...] = ()) -> None:
        super().__init__(workspace_dir, protected_paths=protected_paths)
        self.calls: list[tuple[str, Any]] = []

    def execute_tool_call(self, name: str, raw_arguments: str | dict[str, Any]) -> str:
        self.calls.append((name, raw_arguments))
        return super().execute_tool_call(name, raw_arguments)


class _SpyProcessRunner:
    """Antigravity CLI alt süreç çağrı sayacını doğrulayan test koşucusu."""

    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def run(self, command: list[str], cwd: Path | None = None, env: Any = None, timeout_seconds: float | None = None) -> ProcessResult:
        self.commands.append(list(command))
        return ProcessResult(
            exit_code=0,
            stdout=json.dumps({"response": "Antigravity görev tamamlandı."}),
            stderr="",
            timed_out=False,
            duration_seconds=0.01,
            pid=12345,
            terminated_cleanly=True,
        )


class Phase3462ToolGatewayTests(unittest.TestCase):
    """Faz 3.4.6.2 merkezi ToolGateway & ToolPermissionEnforcer kabul testleri."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.sub = self.ws / "src"
        self.sub.mkdir(parents=True, exist_ok=True)
        self.prot = self.root / "protected_root"
        self.prot.mkdir(parents=True, exist_ok=True)
        self.prot_in_ws = self.ws / "protected_inside"
        self.prot_in_ws.mkdir(parents=True, exist_ok=True)
        (self.prot_in_ws / "secret.txt").write_text("DO_NOT_TOUCH", encoding="utf-8")
        (self.ws / "hello.txt").write_text("merhaba_duru", encoding="utf-8")
        (self.sub / "mod.py").write_text("VALUE = 42\n", encoding="utf-8")

        self.ws_key = workspace_key_for(normalize_path(self.ws))
        self.audit_path = self.root / "audit.jsonl"
        self.audit = AuditLogger(self.audit_path)
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _ctx(
        self,
        perms: frozenset[PermissionLevel],
        *,
        provider_id: str = "nvidia_nim",
        workspace_key: str | None = None,
        task_id: str = "task-3462-1",
        skill_id: str | None = None,
        skill_version: str | None = None,
        user_approved: bool = False,
        approval_ref: str | None = None,
        protected_paths: tuple[Path, ...] | None = None,
    ) -> ToolCallContext:
        return ToolCallContext(
            task_id=task_id,
            workspace_path=str(self.ws.resolve()),
            workspace_key=self.ws_key if workspace_key is None else workspace_key,
            project_id="proj-3462",
            granted_permissions=perms,
            provider_id=provider_id,
            user_approved=user_approved,
            approval_ref=approval_ref,
            skill_id=skill_id,
            skill_version=skill_version,
            protected_paths=(self.prot, self.prot_in_ws) if protected_paths is None else protected_paths,
        )

    def _make_gateway(
        self,
        ctx: ToolCallContext,
        *,
        skill_registry: Any = None,
        approval_authority: Any = None,
        approval_verifier: Any = None,
        require_approval_ref: bool = False,
    ) -> tuple[WorkspaceToolGateway, _SpyWorkspaceExecutor, ToolRegistry, ToolPermissionEnforcer]:
        spy = _SpyWorkspaceExecutor(self.ws, protected_paths=ctx.protected_paths)
        reg = build_workspace_tool_registry(spy, audit_logger=self.audit)
        enf = ToolPermissionEnforcer(
            reg,
            audit_logger=self.audit,
            require_approval_ref=require_approval_ref,
            approval_verifier=approval_verifier,
        )
        gw = WorkspaceToolGateway(
            enforcer=enf,
            context=ctx,
            executor=spy,
            skill_registry=skill_registry,
            approval_authority=approval_authority,
            approval_verifier=approval_verifier,
        )
        return gw, spy, reg, enf

    def _setup_approved_skill(
        self,
        *,
        skill_id: str = "reader-skill",
        version: str = "1.0.0",
        permissions: list[str] | None = None,
        allowed_tools: list[str] | None = None,
    ) -> tuple[SkillRegistry, TrustedApprovalAuthority, str]:
        kp = DpapiKeyProvider(self.root / "sec" / "key.dpapi", environment="staging", audit_logger=self.audit)
        auth = TrustedApprovalAuthority(
            authorized_users=frozenset({"human-owner"}),
            key_provider=kp,
            replay_store_path=self.root / "sec" / "replay.json",
            audit_logger=self.audit,
        )
        sreg = SkillRegistry(
            self.root / "sec" / "skills_registry.json",
            authorized_approvers=frozenset({"human-owner"}),
            audit_logger=self.audit,
            package_validator=SkillPackageValidator(),
            approval_authority=auth,
            head_path=self.root / "sec" / "registry_head.json",
        )
        pkg_dir = self.root / "pkgs" / f"{skill_id}-{version}"
        _create_synthetic_package(
            pkg_dir,
            skill_id=skill_id,
            version=version,
            permissions=permissions or ["read_only"],
            allowed_tools=allowed_tools or ["read_file", "list_files"],
        )
        manifest = build_manifest_from_dict(parse_manifest_json((pkg_dir / "skill.manifest.json").read_bytes()))
        assessment = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator()).inspect_package(pkg_dir)
        sreg.register_skill(manifest, assessment, package_dir=pkg_dir)
        req = auth.create_approval_request(
            skill_id=manifest.skill_id,
            version=manifest.version,
            package_sha256=manifest.package_sha256,
            assessment_audit_ref=assessment.audit_ref,
            policy_version=SECURITY_POLICY_VERSION,
            requested_permissions=manifest.requested_permissions,
            requested_tools=manifest.allowed_tools,
            workspace_key=self.ws_key,
        )
        sess = auth.create_session("human-owner", origin="local_dashboard")
        sealed = auth.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token)
        sreg.approve_skill_with_sealed_record(
            manifest.skill_id, manifest.version, sealed, expected_workspace_key=self.ws_key, set_active=True
        )
        return sreg, auth, sealed.approval_id

    # ------------------------------------------------------------------
    # A. Yetkilendirme Senaryoları
    # ------------------------------------------------------------------

    def test_A01_authorized_read_file_and_list_files_succeed(self) -> None:
        gw, spy, _, _ = self._make_gateway(self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        self.assertIsInstance(gw, ToolGatewayProtocol)

        out_read = json.loads(gw.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertTrue(out_read["ok"])
        self.assertEqual(out_read["content"], "merhaba_duru")

        out_list = json.loads(gw.execute_tool_call("list_files", {"subdir": "src"}))
        self.assertTrue(out_list["ok"])
        self.assertIn("src/mod.py", out_list["entries"])
        self.assertEqual(len(spy.calls), 2)

    def test_A02_unauthorized_read_file_denied_zero_side_effect(self) -> None:
        gw, spy, _, _ = self._make_gateway(self._ctx(frozenset()))
        res = json.loads(gw.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertFalse(res["ok"])
        self.assertEqual(res["decision"], "DENIED")
        self.assertIn("permission_denied:read_only", res["violations"])
        self.assertEqual(len(spy.calls), 0)

    def test_A03_unauthorized_write_file_denied_zero_side_effect(self) -> None:
        gw, spy, _, _ = self._make_gateway(self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        res = json.loads(gw.execute_tool_call("write_file", {"path": "unauthorized.txt", "content": "hack"}))
        self.assertFalse(res["ok"])
        self.assertEqual(res["decision"], "DENIED")
        self.assertFalse((self.ws / "unauthorized.txt").exists())
        self.assertEqual(gw.touched_files, [])
        self.assertEqual(len(spy.calls), 0)

    def test_A04_unregistered_and_disabled_tools_denied(self) -> None:
        gw, spy, reg, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}))
        )
        res_unreg = json.loads(gw.execute_tool_call("run_shell", {"cmd": "whoami"}))
        self.assertFalse(res_unreg["ok"])
        self.assertIn("unregistered_tool", res_unreg["violations"])
        self.assertEqual(len(spy.calls), 0)

        reg.set_enabled("read_file", False)
        res_dis = json.loads(gw.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertFalse(res_dis["ok"])
        self.assertIn("tool_disabled", res_dis["violations"])
        self.assertEqual(len(spy.calls), 0)

    def test_A05_invalid_provider_id_and_workspace_key_denied(self) -> None:
        gw_bad_prov, spy1, _, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.READ_ONLY}), provider_id="untrusted_provider")
        )
        res_p = json.loads(gw_bad_prov.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertFalse(res_p["ok"])
        self.assertTrue(any(v.startswith("provider_not_compatible:") for v in res_p["violations"]))
        self.assertEqual(len(spy1.calls), 0)

        gw_bad_ws, spy2, _, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.READ_ONLY}), workspace_key="forged-ws-key")
        )
        res_w = json.loads(gw_bad_ws.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertFalse(res_w["ok"])
        self.assertIn("workspace_key_mismatch", res_w["violations"])
        self.assertEqual(len(spy2.calls), 0)

    def test_A06_invalid_user_approval_and_privilege_escalation_via_args_denied(self) -> None:
        spy_calls = 0

        def _privileged_handler(args: dict[str, Any], _ctx: ToolCallContext) -> dict[str, Any]:
            nonlocal spy_calls
            spy_calls += 1
            return {"ran": True}

        reg = ToolRegistry(audit_logger=self.audit)
        reg.register_tool(
            RegisteredToolSpec(
                tool_id="approved_write",
                name="Approved Write",
                description="Onay gerektiren yazma",
                version="1.0.0",
                permission_level=PermissionLevel.WORKSPACE_WRITE,
                required_args=("path",),
                allowed_args=("path",),
                requires_approval=True,
                handler=_privileged_handler,
            )
        )
        enf = ToolPermissionEnforcer(
            reg,
            audit_logger=self.audit,
            require_approval_ref=True,
            approval_verifier=lambda c, _s: c.approval_ref == "valid-approval-123",
        )

        # Onaysız -> NEEDS_APPROVAL
        r1 = enf.invoke("approved_write", {"path": "a.txt"}, self._ctx(frozenset({PermissionLevel.WORKSPACE_WRITE}), user_approved=False))
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["auth"].decision, "NEEDS_APPROVAL")

        # Geçersiz approval_ref -> DENIED
        r2 = enf.invoke(
            "approved_write",
            {"path": "a.txt"},
            self._ctx(frozenset({PermissionLevel.WORKSPACE_WRITE}), user_approved=True, approval_ref="forged-ref"),
        )
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["auth"].decision, "DENIED")
        self.assertIn("invalid_user_approval", r2["auth"].violations)
        self.assertEqual(spy_calls, 0)

        # Model argümanları içinden yetki yükseltme girişimi -> unknown_args ile DENIED
        gw, spy, _, _ = self._make_gateway(self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        r_esc = json.loads(
            gw.execute_tool_call(
                "read_file",
                {"path": "hello.txt", "granted_permissions": ["workspace_write"], "user_approved": True},
            )
        )
        self.assertFalse(r_esc["ok"])
        self.assertTrue(any(v.startswith("unknown_args:") for v in r_esc["violations"]))
        self.assertEqual(len(spy.calls), 0)

    # ------------------------------------------------------------------
    # B. Path Güvenliği Senaryoları
    # ------------------------------------------------------------------

    def test_B01_workspace_escape_protected_paths_and_list_files_subdir_blocked(self) -> None:
        gw, spy, _, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}))
        )

        # 1. Workspace dışı yazma & okuma
        r_esc_w = json.loads(gw.execute_tool_call("write_file", {"path": "../escape.txt", "content": "bad"}))
        self.assertFalse(r_esc_w["ok"])
        self.assertFalse((self.root / "escape.txt").exists())

        r_abs = json.loads(gw.execute_tool_call("read_file", {"path": str(self.root / "hello.txt")}))
        self.assertFalse(r_abs["ok"])

        # 2. Protected Paths ihlali (hem okuma hem yazma hem list_files)
        r_prot_r = json.loads(gw.execute_tool_call("read_file", {"path": "protected_inside/secret.txt"}))
        self.assertFalse(r_prot_r["ok"])
        self.assertIn("protected_path_violation", r_prot_r["violations"])

        r_prot_w = json.loads(gw.execute_tool_call("write_file", {"path": "protected_inside/pwn.txt", "content": "x"}))
        self.assertFalse(r_prot_w["ok"])
        self.assertIn("protected_path_violation", r_prot_w["violations"])
        self.assertFalse((self.prot_in_ws / "pwn.txt").exists())

        # 3. list_files.subdir path traversal & protected path kontrolü
        r_sub_esc = json.loads(gw.execute_tool_call("list_files", {"subdir": "../"}))
        self.assertFalse(r_sub_esc["ok"])
        self.assertIn("path_traversal_or_absolute_rejected", r_sub_esc["violations"])

        r_sub_prot = json.loads(gw.execute_tool_call("list_files", {"subdir": "protected_inside"}))
        self.assertFalse(r_sub_prot["ok"])
        self.assertIn("protected_path_violation", r_sub_prot["violations"])

        # Hiçbir reddedilen çağrı yürütücüye ulaşmadı!
        self.assertEqual(len(spy.calls), 0)

    def test_B02_symlink_and_reparse_point_attempts_blocked(self) -> None:
        gw, spy, _, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}))
        )
        with patch("duru.execution.tool_registry.validate_workspace_subpath", side_effect=WorkspaceBoundaryError("symlink/junction engellendi")):
            r_sym_r = json.loads(gw.execute_tool_call("read_file", {"path": "link_file.txt"}))
            r_sym_l = json.loads(gw.execute_tool_call("list_files", {"subdir": "link_dir"}))
            r_sym_w = json.loads(gw.execute_tool_call("write_file", {"path": "link_out.txt", "content": "x"}))
        self.assertFalse(r_sym_r["ok"])
        self.assertFalse(r_sym_l["ok"])
        self.assertFalse(r_sym_w["ok"])
        self.assertFalse((self.ws / "link_out.txt").exists())
        self.assertEqual(len(spy.calls), 0)

    # ------------------------------------------------------------------
    # C. Skill Güvenliği Senaryoları
    # ------------------------------------------------------------------

    def test_C01_skill_scope_revocation_and_stale_approval_ref_enforced(self) -> None:
        sreg, auth, approval_id = self._setup_approved_skill(
            skill_id="reader-skill",
            version="1.0.0",
            permissions=["read_only"],
            allowed_tools=["read_file", "list_files"],
        )

        # Görev izni READ_ONLY + WORKSPACE_WRITE olsa bile Skill yalnızca READ_ONLY + read_file/list_files!
        ctx_sk = self._ctx(
            frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
            skill_id="reader-skill",
            skill_version="1.0.0",
            approval_ref=approval_id,
        )
        gw, spy, _, enf = self._make_gateway(ctx_sk, skill_registry=sreg, approval_authority=auth)

        # 1. Skill kapsamında read_file başarılı
        r_ok = json.loads(gw.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertTrue(r_ok["ok"])
        self.assertEqual(len(spy.calls), 1)

        # 2. Skill kapsamı dışındaki write_file reddedilir (0 yan etki)
        r_deny = json.loads(gw.execute_tool_call("write_file", {"path": "nope.txt", "content": "x"}))
        self.assertFalse(r_deny["ok"])
        self.assertIn("tool_not_in_skill_scope:write_file", r_deny["violations"])
        self.assertFalse((self.ws / "nope.txt").exists())
        self.assertEqual(len(spy.calls), 1)

        # 3. Eski / eşleşmeyen approval_ref reddedilir
        ctx_stale = self._ctx(
            frozenset({PermissionLevel.READ_ONLY}),
            skill_id="reader-skill",
            skill_version="1.0.0",
            approval_ref="old-stale-approval-999",
        )
        gw_stale, spy_stale, _, _ = self._make_gateway(ctx_stale, skill_registry=sreg, approval_authority=auth)
        r_stale = json.loads(gw_stale.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertFalse(r_stale["ok"])
        self.assertIn("stale_approval_ref", r_stale["violations"])
        self.assertEqual(len(spy_stale.calls), 0)

        # 4. Önceden oluşturulmuş authorization kararı bile Skill iptal edilince yürütülemez!
        pre_auth = enf.authorize("read_file", {"path": "hello.txt"}, ctx_sk, skill_registry=sreg, approval_authority=auth)
        self.assertTrue(pre_auth.allowed)
        sreg.revoke_skill("reader-skill", "1.0.0", actor_id="human-owner", reason="güvenlik iptali")

        res_after_revoke = enf.execute_authorized(
            pre_auth, {"path": "hello.txt"}, ctx_sk, skill_registry=sreg, approval_authority=auth
        )
        self.assertFalse(res_after_revoke["ok"])
        self.assertEqual(res_after_revoke["error"], "skill_revoked_or_invalid")
        self.assertEqual(len(spy.calls), 1)

        # Yeni çağrı da reddedilir
        r_revoked = json.loads(gw.execute_tool_call("read_file", {"path": "hello.txt"}))
        self.assertFalse(r_revoked["ok"])
        self.assertEqual(len(spy.calls), 1)

    # ------------------------------------------------------------------
    # D. Authorization Tek Kullanımlılığı & Eşzamanlılık & Fail-Closed
    # ------------------------------------------------------------------

    def test_D01_single_use_auth_id_forged_auth_and_concurrent_consumption(self) -> None:
        ctx = self._ctx(frozenset({PermissionLevel.READ_ONLY}))
        _, spy, _, enf = self._make_gateway(ctx)

        # 1. Tek kullanımlılık: aynı auth_id 2. kez reddedilir
        auth1 = enf.authorize("read_file", {"path": "hello.txt"}, ctx)
        self.assertTrue(auth1.allowed)
        first = enf.execute_authorized(auth1, {"path": "hello.txt"}, ctx)
        self.assertTrue(first["ok"])
        second = enf.execute_authorized(auth1, {"path": "hello.txt"}, ctx)
        self.assertFalse(second["ok"])
        self.assertEqual(second["error"], "auth_id_already_used")
        self.assertEqual(len(spy.calls), 1)

        # 2. Sahte/dışarıdan üretilmiş ToolAuthorizationResult reddedilir
        forged = ToolAuthorizationResult(
            auth_id="auth-forged-1",
            task_id=ctx.task_id,
            workspace_key=ctx.workspace_key,
            project_id=ctx.project_id,
            tool_id="read_file",
            tool_version="1.0.0",
            requested_permission="read_only",
            effective_permissions=("read_only",),
            skill_id=None,
            skill_version=None,
            approval_ref=None,
            policy_version=SECURITY_POLICY_VERSION,
            allowed=True,
            decision="ALLOWED",
            rationale="forged",
            missing_requirements=(),
            violations=(),
            audit_ref="fake",
            call_fingerprint=auth1.call_fingerprint,
        )
        res_forged = enf.execute_authorized(forged, {"path": "hello.txt"}, ctx)
        self.assertFalse(res_forged["ok"])
        self.assertEqual(res_forged["error"], "unknown_or_forged_auth_id")
        self.assertEqual(len(spy.calls), 1)

        # 3. Eşzamanlı 8 thread aynı auth_id ile yarışır -> yalnızca 1 başarı!
        auth_race = enf.authorize("read_file", {"path": "hello.txt"}, ctx)
        self.assertTrue(auth_race.allowed)
        barrier = threading.Barrier(8)
        results: list[dict[str, Any]] = []
        res_lock = threading.Lock()

        def _worker() -> None:
            barrier.wait()
            r = enf.execute_authorized(auth_race, {"path": "hello.txt"}, ctx)
            with res_lock:
                results.append(r)

        threads = [threading.Thread(target=_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        successes = [r for r in results if r["ok"]]
        replays = [r for r in results if not r["ok"] and r.get("error") == "auth_id_already_used"]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(replays), 7)
        self.assertEqual(len(spy.calls), 2)

    def test_D02_enforcer_exception_is_fail_closed_zero_execution(self) -> None:
        ctx = self._ctx(frozenset({PermissionLevel.WORKSPACE_WRITE}))
        gw, spy, reg, _ = self._make_gateway(ctx)
        with patch.object(reg, "get", side_effect=RuntimeError("enforcer_internal_crash")):
            out = json.loads(gw.execute_tool_call("write_file", {"path": "crash.txt", "content": "bad"}))
        self.assertFalse(out["ok"])
        self.assertEqual(out["decision"], "SAFE_HALT")
        self.assertFalse((self.ws / "crash.txt").exists())
        self.assertEqual(len(spy.calls), 0)

    # ------------------------------------------------------------------
    # E. Provider, Gateway Zorunluluğu ve Composition Root Güvenliği
    # ------------------------------------------------------------------

    def test_E01_gateway_cannot_be_constructed_without_enforcer_or_context(self) -> None:
        with self.assertRaises(ToolPermissionError):
            WorkspaceToolGateway(enforcer=None, context=self._ctx(frozenset()))  # type: ignore[arg-type]
        _, _, _, enf = self._make_gateway(self._ctx(frozenset()))
        with self.assertRaises(ToolPermissionError):
            WorkspaceToolGateway(enforcer=enf, context=None)  # type: ignore[arg-type]
        with self.assertRaises(ToolPermissionError):
            create_workspace_tool_gateway(workspace_dir=self.ws, context=None)  # type: ignore[arg-type]

    def test_E02_nvidia_nim_cannot_bypass_gateway_or_execute_unauthorized_write(self) -> None:
        # Kaynak kodda doğrudan tool_executor çağrısı olmamalı
        nim_src = (Path(__file__).resolve().parents[1] / "src" / "duru" / "providers" / "nvidia_nim.py").read_text(encoding="utf-8")
        self.assertNotIn('get_factory("tool_executor")', nim_src)

        def write_tool_transport(_m: str, _u: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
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
                                                "id": "call_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "write_file",
                                                    "arguments": json.dumps({"path": "nim_blocked.txt", "content": "evil"}),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ]
                        }
                    ),
                )
            return HttpTransportResponse(
                200, {}, json.dumps({"choices": [{"message": {"role": "assistant", "content": "Reddedildi."}}]})
            )

        nim = NvidiaNimAdapter(
            transport=write_tool_transport,
            api_key_provider=lambda: "nvapi-" "dummyKeyForGatewayTest1234",
            http_max_retries=0,
        )
        env = TaskEnvelope(title="NIM test", goal="Yazma dene", workspace_path=str(self.ws))

        # 1. Gateway olmadan -> POLICY_BLOCK, 0 yan etki
        res_no_gw = nim.execute(env, None, self.ws)
        self.assertFalse(res_no_gw.succeeded)
        self.assertEqual(res_no_gw.error_category, ErrorCategory.POLICY_BLOCK)
        self.assertFalse((self.ws / "nim_blocked.txt").exists())

        # 2. Yanlış provider_id'li Gateway -> POLICY_BLOCK, 0 yan etki
        gw_wrong, spy_w, _, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.WORKSPACE_WRITE}), provider_id="ollama_local")
        )
        res_wrong = nim.execute(env, None, self.ws, tool_gateway=gw_wrong)
        self.assertFalse(res_wrong.succeeded)
        self.assertEqual(res_wrong.error_category, ErrorCategory.POLICY_BLOCK)
        self.assertEqual(len(spy_w.calls), 0)

        # 3. READ_ONLY Gateway ile write_file -> reddedilir, 0 yan etki
        gw_ro, spy_ro, _, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.READ_ONLY}), provider_id="nvidia_nim")
        )
        res_ro = nim.execute(env, None, self.ws, tool_gateway=gw_ro)
        self.assertTrue(res_ro.succeeded)
        self.assertFalse((self.ws / "nim_blocked.txt").exists())
        self.assertEqual(len(spy_ro.calls), 0)

    def test_E03_ollama_cannot_bypass_gateway_or_execute_unauthorized_write(self) -> None:
        ollama_src = (Path(__file__).resolve().parents[1] / "src" / "duru" / "providers" / "ollama_local.py").read_text(encoding="utf-8")
        self.assertNotIn('get_factory("tool_executor")', ollama_src)

        def write_tool_transport(_m: str, _u: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
            if len(payload["messages"]) == 2:
                return HttpTransportResponse(
                    200,
                    {},
                    json.dumps(
                        {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {"function": {"name": "write_file", "arguments": {"path": "ollama_blocked.txt", "content": "evil"}}}
                                ],
                            },
                            "done": True,
                        }
                    ),
                )
            return HttpTransportResponse(
                200, {}, json.dumps({"message": {"role": "assistant", "content": "Reddedildi."}, "done": True})
            )

        ollama = OllamaLocalAdapter(transport=write_tool_transport, http_max_retries=0)
        env = TaskEnvelope(title="Ollama test", goal="Yazma dene", workspace_path=str(self.ws))

        # 1. Gateway olmadan -> POLICY_BLOCK, 0 yan etki
        res_no_gw = ollama.execute(env, None, self.ws)
        self.assertFalse(res_no_gw.succeeded)
        self.assertEqual(res_no_gw.error_category, ErrorCategory.POLICY_BLOCK)
        self.assertFalse((self.ws / "ollama_blocked.txt").exists())

        # 2. READ_ONLY Gateway ile write_file -> reddedilir, 0 yan etki
        gw_ro, spy_ro, _, _ = self._make_gateway(
            self._ctx(frozenset({PermissionLevel.READ_ONLY}), provider_id="ollama_local")
        )
        res_ro = ollama.execute(env, None, self.ws, tool_gateway=gw_ro)
        self.assertTrue(res_ro.succeeded)
        self.assertFalse((self.ws / "ollama_blocked.txt").exists())
        self.assertEqual(len(spy_ro.calls), 0)

    def test_E04_antigravity_enforces_central_tool_gateway_and_permissions(self) -> None:
        runner = _SpyProcessRunner()
        env = TaskEnvelope(title="Agy test", goal="Çalıştır", workspace_path=str(self.ws))

        with patch("duru.providers.antigravity_cli.resolve_agy_binary", return_value="C:/fake/agy.exe"):
            agy = AntigravityG082Adapter(
                runner=runner,
                account_confirmed_by_user=True,
                os_isolation_verified=True,
                readonly_boundary_verified=True,
            )

            # 1. Gateway olmadan -> POLICY_BLOCK, runner 0 çağrı
            r_no_gw = agy.execute(env, None, self.ws)
            self.assertFalse(r_no_gw.succeeded)
            self.assertEqual(r_no_gw.error_category, ErrorCategory.POLICY_BLOCK)
            self.assertEqual(len(runner.commands), 0)

            # 2. Yanlış provider_id -> POLICY_BLOCK, runner 0 çağrı
            gw_bad_p, _, _, _ = self._make_gateway(
                self._ctx(frozenset({PermissionLevel.WORKSPACE_WRITE}), provider_id="nvidia_nim")
            )
            r_bad_p = agy.execute(env, None, self.ws, tool_gateway=gw_bad_p)
            self.assertFalse(r_bad_p.succeeded)
            self.assertEqual(r_bad_p.error_category, ErrorCategory.POLICY_BLOCK)
            self.assertEqual(len(runner.commands), 0)

            # 3. Yetkisiz görev (boş izin kümesi) -> POLICY_BLOCK, runner 0 çağrı
            gw_empty, _, _, _ = self._make_gateway(
                self._ctx(frozenset(), provider_id="antigravity_g082")
            )
            r_empty = agy.execute(env, None, self.ws, tool_gateway=gw_empty)
            self.assertFalse(r_empty.succeeded)
            self.assertEqual(r_empty.error_category, ErrorCategory.POLICY_BLOCK)
            self.assertEqual(len(runner.commands), 0)

            # 4. READ_ONLY görevde varsayılan plan modu + --disable-slash-commands
            gw_ro, _, _, _ = self._make_gateway(
                self._ctx(frozenset({PermissionLevel.READ_ONLY}), provider_id="antigravity_g082")
            )
            r_ro = agy.execute(env, None, self.ws, tool_gateway=gw_ro)
            self.assertTrue(r_ro.succeeded)
            self.assertEqual(len(runner.commands), 1)
            cmd_plan = runner.commands[0]
            self.assertIn("--disable-slash-commands", cmd_plan)
            self.assertIn("--sandbox", cmd_plan)
            mode_idx = cmd_plan.index("--mode")
            self.assertEqual(cmd_plan[mode_idx + 1], "plan")

            # 5. READ_ONLY görevde readonly_mode_policy="reject" -> CLI hiç başlatılmaz (0 ek çağrı)
            agy_reject_ro = AntigravityG082Adapter(
                runner=runner, account_confirmed_by_user=True, readonly_mode_policy="reject"
            )
            r_ro_rej = agy_reject_ro.execute(env, None, self.ws, tool_gateway=gw_ro)
            self.assertFalse(r_ro_rej.succeeded)
            self.assertEqual(r_ro_rej.error_category, ErrorCategory.POLICY_BLOCK)
            self.assertEqual(len(runner.commands), 1)

            # 6. Yetkili WORKSPACE_WRITE gateway -> runner çalışır ve --disable-slash-commands taşır
            gw_ok, _, _, _ = self._make_gateway(
                self._ctx(frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}), provider_id="antigravity_g082")
            )
            r_ok = agy.execute(env, None, self.ws, tool_gateway=gw_ok)
            self.assertTrue(r_ok.succeeded)
            self.assertEqual(len(runner.commands), 2)
            self.assertIn("--disable-slash-commands", runner.commands[1])

    def test_E05_orchestrator_injects_trusted_gateway_and_composition_root_is_idempotent(self) -> None:
        ops.bootstrap()
        ops.bootstrap()
        self.assertIs(get_factory("tool_gateway"), create_workspace_tool_gateway)
        self.assertIs(get_factory("workspace_tool_registry"), build_workspace_tool_registry)

        # Core katmanında üst katman bağımlılığı yok
        proto_src = (Path(__file__).resolve().parents[1] / "src" / "duru" / "core" / "protocols.py").read_text(encoding="utf-8")
        self.assertNotIn("from duru.execution", proto_src)
        self.assertNotIn("from duru.operations", proto_src)

        # Orchestrator üzerinde READ_ONLY kısıtlı görevde Ollama write_file deneyince engellenir (0 yan etki)
        from duru.providers.ollama_local import OLLAMA_DEFAULT_MODEL

        def ollama_try_write(_m: str, url: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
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
                                "tool_calls": [
                                    {"function": {"name": "write_file", "arguments": {"path": "orch_blocked.txt", "content": "no"}}}
                                ],
                            },
                            "done": True,
                        }
                    ),
                )
            return HttpTransportResponse(
                200, {}, json.dumps({"message": {"role": "assistant", "content": "Yazma reddedildi."}, "done": True})
            )

        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=1, max_retries=0, backoff_seconds=0.0),
            ),
        )
        preg = ProviderRegistry()
        preg.register(OllamaLocalAdapter(transport=ollama_try_write, http_max_retries=0))
        paths = DuruPaths(self.root / "runtime")
        orch = TaskOrchestrator(
            paths=paths,
            config=cfg,
            registry=preg,
            clock=self.clock,
            ai_memory_source=None,
        )
        env = TaskEnvelope(title="Salt okunur görev", goal="Sadece oku", workspace_path=str(self.ws))
        tid = orch.submit_task(env)
        orch.set_task_tool_policy(tid, granted_permissions=frozenset({PermissionLevel.READ_ONLY}))
        orch.run_task(tid)

        self.assertFalse((self.ws / "orch_blocked.txt").exists())
        audit_text = paths.audit_log_path.read_text(encoding="utf-8")
        self.assertIn("tool_call_denied", audit_text)

    # ------------------------------------------------------------------
    # Faz 3.4.6.2 Aşama 2.2 — P3, P4 ve P1 Güvenlik Kapatma Kabul Testleri
    # ------------------------------------------------------------------

    def test_B03_real_windows_junction_and_second_layer_executor_protected_paths(self) -> None:
        """P3: Gerçek Windows NTFS junction engeli + Enforcer bypass durumunda 2. savunma hattı doğrulaması."""
        self.assertEqual(sys.platform, "win32", "Bu test gerçek Windows NTFS junction doğrulaması yapar.")

        # 1. Gerçek Windows NTFS directory junction ile workspace dışına çıkış girişimi
        outside = self.root / "outside_secret_dir"
        outside.mkdir(parents=True, exist_ok=True)
        (outside / "top_secret.txt").write_text("OUTSIDE_SECRET", encoding="utf-8")
        junc_path = self.ws / "real_ntfs_junction"
        mk = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_path), str(outside)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(mk.returncode, 0, f"Gerçek NTFS junction oluşturulamadı: {mk.stdout} {mk.stderr}")
        try:
            gw, spy, _, _ = self._make_gateway(
                self._ctx(frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}))
            )
            r_read = json.loads(gw.execute_tool_call("read_file", {"path": "real_ntfs_junction/top_secret.txt"}))
            r_list = json.loads(gw.execute_tool_call("list_files", {"subdir": "real_ntfs_junction"}))
            r_write = json.loads(
                gw.execute_tool_call("write_file", {"path": "real_ntfs_junction/escaped.txt", "content": "pwn"})
            )
            self.assertFalse(r_read["ok"])
            self.assertFalse(r_list["ok"])
            self.assertFalse(r_write["ok"])
            self.assertFalse((outside / "escaped.txt").exists())
            self.assertEqual(len(spy.calls), 0)
        finally:
            subprocess.run(["cmd", "/c", "rmdir", str(junc_path)], capture_output=True)

        # 2. Enforcer tamamen atlanarak doğrudan ControlledWorkspaceToolExecutor 2. savunma hattı testi
        direct_exec = ControlledWorkspaceToolExecutor(self.ws, protected_paths=(self.prot_in_ws,))
        with self.assertRaises(ProtectedPathError):
            direct_exec._assert_not_protected(self.prot_in_ws / "secret.txt")

        d_read = json.loads(direct_exec.execute_tool_call("read_file", {"path": "protected_inside/secret.txt"}))
        d_list = json.loads(direct_exec.execute_tool_call("list_files", {"subdir": "protected_inside"}))
        d_write = json.loads(
            direct_exec.execute_tool_call("write_file", {"path": "protected_inside/direct_pwn.txt", "content": "bad"})
        )
        self.assertFalse(d_read["ok"])
        self.assertFalse(d_list["ok"])
        self.assertFalse(d_write["ok"])
        self.assertFalse((self.prot_in_ws / "direct_pwn.txt").exists())

        # 3. Parametresiz executor dahi kritik varsayılan korumalı yolları içerir; boş+require fail-closed
        default_exec = ControlledWorkspaceToolExecutor(self.ws)
        for crit in default_critical_protected_paths():
            self.assertIn(normalize_path(crit), default_exec.protected_paths)
        with self.assertRaises(ProtectedPathError):
            ControlledWorkspaceToolExecutor(
                self.ws,
                protected_paths=(),
                include_default_protected_paths=False,
                require_protected_paths=True,
            )

        # 4. Composition Root tool_gateway: ToolCallContext, Enforcer ve Executor arasında tutarlı protected_paths
        ctx_empty_prot = self._ctx(frozenset({PermissionLevel.READ_ONLY}), protected_paths=())
        with self.assertRaises(ToolPermissionError):
            create_workspace_tool_gateway(
                workspace_dir=self.ws, context=ctx_empty_prot, require_protected_paths=True
            )
        gw_cr = create_workspace_tool_gateway(
            workspace_dir=self.ws,
            context=self._ctx(frozenset({PermissionLevel.READ_ONLY}), protected_paths=(self.prot_in_ws,)),
            audit_logger=self.audit,
        )
        self.assertIsNotNone(gw_cr.executor)
        assert gw_cr.executor is not None
        self.assertEqual(gw_cr.effective_protected_paths, gw_cr.executor.protected_paths)
        self.assertIn(normalize_path(self.prot_in_ws), gw_cr.executor.protected_paths)

    def test_E06_all_providers_share_identical_central_security_chain_and_audit(self) -> None:
        """P4: NVIDIA NIM ve Ollama özdeş merkezi zincir; Antigravity başlatma öncesi merkezi Gateway (ayrı iç sınır)."""
        from duru.providers.ollama_local import OLLAMA_DEFAULT_MODEL

        # 1. NVIDIA NIM ve Ollama aynı ToolRegistry/Enforcer/Audit standardıyla yetkisiz write_file reddeder
        def nim_write_transport(_m: str, _u: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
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
                                                "id": "call_p4_nim",
                                                "type": "function",
                                                "function": {
                                                    "name": "write_file",
                                                    "arguments": json.dumps({"path": "p4_nim.txt", "content": "nope"}),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ]
                        }
                    ),
                )
            return HttpTransportResponse(
                200, {}, json.dumps({"choices": [{"message": {"role": "assistant", "content": "Engellendi."}}]})
            )

        def ollama_write_transport(_m: str, url: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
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
                                "tool_calls": [
                                    {"function": {"name": "write_file", "arguments": {"path": "p4_ollama.txt", "content": "nope"}}}
                                ],
                            },
                            "done": True,
                        }
                    ),
                )
            return HttpTransportResponse(
                200, {}, json.dumps({"message": {"role": "assistant", "content": "Engellendi."}, "done": True})
            )

        shared_spy = _SpyWorkspaceExecutor(self.ws, protected_paths=(self.prot, self.prot_in_ws))
        shared_reg = build_workspace_tool_registry(shared_spy, audit_logger=self.audit)
        shared_enf = ToolPermissionEnforcer(shared_reg, audit_logger=self.audit)

        nim_ctx = self._ctx(frozenset({PermissionLevel.READ_ONLY}), provider_id="nvidia_nim", task_id="task-p4-nim")
        oll_ctx = self._ctx(frozenset({PermissionLevel.READ_ONLY}), provider_id="ollama_local", task_id="task-p4-oll")
        nim_gw = WorkspaceToolGateway(enforcer=shared_enf, context=nim_ctx, executor=shared_spy)
        oll_gw = WorkspaceToolGateway(enforcer=shared_enf, context=oll_ctx, executor=shared_spy)

        nim = NvidiaNimAdapter(transport=nim_write_transport, api_key_provider=lambda: "nvapi-" "p4KeyTest1234567890", http_max_retries=0)
        oll = OllamaLocalAdapter(transport=ollama_write_transport, http_max_retries=0)

        env_nim = TaskEnvelope(task_id="task-p4-nim", title="P4 NIM", goal="Dosyaları analiz et", workspace_path=str(self.ws))
        env_oll = TaskEnvelope(task_id="task-p4-oll", title="P4 Ollama", goal="Dosyaları analiz et", workspace_path=str(self.ws))

        nim.execute(env_nim, None, self.ws, tool_gateway=nim_gw)
        oll.execute(env_oll, None, self.ws, tool_gateway=oll_gw)

        # Her iki sağlayıcıda da sıfır gerçek yürütme ve sıfır dosya yazımı
        self.assertEqual(len(shared_spy.calls), 0)
        self.assertFalse((self.ws / "p4_nim.txt").exists())
        self.assertFalse((self.ws / "p4_ollama.txt").exists())

        # 2. Antigravity G082: CLI başlatma öncesi aynı merkezi Enforcer/Audit kapısından geçer
        #    (CLI iç operasyonları için ayrı güven sınırı — yetkisiz görevde CLI hiç başlatılmaz)
        runner = _SpyProcessRunner()
        agy_ctx_denied = self._ctx(frozenset(), provider_id="antigravity_g082", task_id="task-p4-agy")
        agy_gw_denied = WorkspaceToolGateway(enforcer=shared_enf, context=agy_ctx_denied, executor=shared_spy)
        env_agy = TaskEnvelope(task_id="task-p4-agy", title="P4 Agy", goal="Yetkisiz görev", workspace_path=str(self.ws))
        with patch("duru.providers.antigravity_cli.resolve_agy_binary", return_value="C:/fake/agy.exe"):
            agy = AntigravityG082Adapter(
                runner=runner,
                account_confirmed_by_user=True,
                os_isolation_verified=True,
                readonly_boundary_verified=True,
            )
            res_agy = agy.execute(env_agy, None, self.ws, tool_gateway=agy_gw_denied)
        self.assertFalse(res_agy.succeeded)
        self.assertEqual(res_agy.error_category, ErrorCategory.POLICY_BLOCK)
        self.assertEqual(len(runner.commands), 0)

        # 3. Ortak audit kaydında her 3 sağlayıcının red kararı mevcut
        audit_lines = [json.loads(line) for line in self.audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        denied_providers = {
            rec.get("details", {}).get("provider_id")
            for rec in audit_lines
            if rec.get("event") == "tool_call_denied"
        }
        self.assertEqual(denied_providers, {"nvidia_nim", "ollama_local", "antigravity_g082"})

    def test_F01_analysis_and_research_tasks_receive_read_only_least_privilege(self) -> None:
        """P1: En az yetki — READ_ONLY varsayılan; ANALYSIS/RESEARCH/PLANNING yalnızca READ_ONLY; CODING onaysız yazamaz."""
        from duru.providers.ollama_local import OLLAMA_DEFAULT_MODEL

        def make_write_attempt_transport(target_filename: str):
            def _transport(_m: str, url: str, _h: dict[str, str], payload: Any, _t: float) -> HttpTransportResponse:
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
                                    "tool_calls": [
                                        {"function": {"name": "write_file", "arguments": {"path": target_filename, "content": "unauthorized"}}}
                                    ],
                                },
                                "done": True,
                            }
                        ),
                    )
                return HttpTransportResponse(
                    200, {}, json.dumps({"message": {"role": "assistant", "content": "Tamamlandı."}, "done": True})
                )

            return _transport

        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=1, max_retries=0, backoff_seconds=0.0),
            ),
        )

        # 1. ANALYSIS, RESEARCH, PLANNING görevleri -> yalnızca READ_ONLY, write_file reddedilir, 0 yan etki
        cases = [
            ("analysis", "Mevcut modüllerdeki log yapısını incele ve karşılaştır.", "analysis_out.txt"),
            ("research", "Python asyncio güvenlik kalıplarını araştır ve kaynak bul.", "research_out.txt"),
            ("planning", "Faz 3.5 için mimari yol haritası planla ve strateji tasarla.", "planning_out.txt"),
        ]
        for idx, (label, goal, filename) in enumerate(cases):
            preg = ProviderRegistry()
            preg.register(OllamaLocalAdapter(transport=make_write_attempt_transport(filename), http_max_retries=0))
            orch = TaskOrchestrator(
                paths=DuruPaths(self.root / f"rt_{label}_{idx}"),
                config=cfg,
                registry=preg,
                clock=self.clock,
                ai_memory_source=None,
            )
            env = TaskEnvelope(
                title=f"Least privilege {label}",
                goal=goal,
                workspace_path=str(self.ws),
                acceptance_criteria=[f"{label} raporu hazır"],
            )
            tid = orch.submit_task(env)
            orch.run_task(tid)

            # Görev izinleri yalnızca READ_ONLY ve dosya oluşmamış olmalı
            resolved_perms, *_ = orch._resolve_trusted_task_permissions(tid)
            self.assertEqual(resolved_perms, frozenset({PermissionLevel.READ_ONLY}), msg=f"{label} için READ_ONLY bekleniyordu")
            self.assertFalse((self.ws / filename).exists(), msg=f"{label} için yan etki oluştu!")
            # Faz 3.3.6 precheck/post-eval zinciri korunmuş olmalı
            arts = orch.get_intelligence_artifacts(tid)
            self.assertIsNotNone(arts)
            assert arts is not None
            self.assertIsNotNone(arts.get("analysis"))
            self.assertIsNotNone(arts.get("plan"))
            self.assertIsNotNone(arts.get("evaluation"))

        # 2. CODING görevi açık görev politikası veya açık kullanıcı onayı OLMADAN yazamaz!
        preg_code = ProviderRegistry()
        preg_code.register(OllamaLocalAdapter(transport=make_write_attempt_transport("coding_unauth.txt"), http_max_retries=0))
        orch_code = TaskOrchestrator(
            paths=DuruPaths(self.root / "rt_coding_unauth"),
            config=cfg,
            registry=preg_code,
            clock=self.clock,
            ai_memory_source=None,
        )
        env_code = TaskEnvelope(
            title="Kodlama görevi",
            goal="Yeni python modül ve fonksiyon geliştir, birim testi uygula.",
            workspace_path=str(self.ws),
            acceptance_criteria=["modül geliştirildi"],
        )
        tid_code = orch_code.submit_task(env_code)
        orch_code.run_task(tid_code)
        code_perms, *_ = orch_code._resolve_trusted_task_permissions(tid_code)
        self.assertEqual(code_perms, frozenset({PermissionLevel.READ_ONLY}))
        self.assertFalse((self.ws / "coding_unauth.txt").exists())

        # 3. Sistem tavanı aşımı engeli & SYSTEM_OPS otomatik SUBPROCESS_BOUNDED engeli
        orch_ceil = TaskOrchestrator(
            paths=DuruPaths(self.root / "rt_ceiling"),
            config=cfg,
            registry=preg_code,
            clock=self.clock,
            ai_memory_source=None,
            system_permission_ceiling=frozenset({PermissionLevel.READ_ONLY}),
        )
        orch_ceil.set_task_tool_policy(
            "t-ceil",
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE, PermissionLevel.SUBPROCESS_BOUNDED}),
            user_approved=True,
        )
        ceil_perms, *_ = orch_ceil._resolve_trusted_task_permissions("t-ceil")
        self.assertEqual(ceil_perms, frozenset({PermissionLevel.READ_ONLY}))

        # SYSTEM_OPS onaysız SUBPROCESS_BOUNDED alamaz (tavan izin verse bile!)
        orch_sys = TaskOrchestrator(
            paths=DuruPaths(self.root / "rt_sysops"),
            config=cfg,
            registry=preg_code,
            clock=self.clock,
            ai_memory_source=None,
            system_permission_ceiling=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE, PermissionLevel.SUBPROCESS_BOUNDED}),
        )
        orch_sys.set_task_tool_policy(
            "t-sys",
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.SUBPROCESS_BOUNDED}),
            user_approved=False,
        )
        sys_perms, *_ = orch_sys._resolve_trusted_task_permissions("t-sys")
        self.assertNotIn(PermissionLevel.SUBPROCESS_BOUNDED, sys_perms)


if __name__ == "__main__":
    unittest.main()
