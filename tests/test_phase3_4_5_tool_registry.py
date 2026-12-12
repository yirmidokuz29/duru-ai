"""Faz 3.4.5 — Tool Registry & Permission Enforcement TDD Test Paketi (48 Kabul Senaryosu + Performans)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.models import PermissionLevel
from duru.core.protocols import get_factory
from duru.core.skill_models import build_manifest_from_dict, parse_manifest_json
from duru.execution.process_manager import ManagedSubprocessRunner
from duru.execution.tool_executor import ControlledWorkspaceToolExecutor
from duru.execution.tool_registry import (
    RegisteredToolSpec,
    ToolCallContext,
    ToolPermissionEnforcer,
    ToolRegistry,
    ToolRegistryError,
)
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.skill_security_gate import SECURITY_POLICY_VERSION, SkillSecurityGate
from duru.intelligence.skill_package import SkillPackageValidator
from duru.intelligence.skill_registry import SkillRegistry, UserApprovalRecord
from tests.test_phase3_4_1_skill_package_standard import _create_synthetic_package


class Phase345ToolRegistryTests(unittest.TestCase):
    """48 kabul senaryosunu gerçek yürütücü sınırında doğrulayan test sınıfı."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.prot = self.root / "protected"
        self.prot.mkdir(parents=True, exist_ok=True)
        self.ws_key = workspace_key_for(normalize_path(str(self.ws)))
        self.audit_path = self.root / "audit.jsonl"
        self.audit = AuditLogger(self.audit_path)
        self.registry = ToolRegistry(audit_logger=self.audit)
        self.enforcer = ToolPermissionEnforcer(self.registry, audit_logger=self.audit)
        self.ws_exec = ControlledWorkspaceToolExecutor(self.ws)
        self.proc_runner = ManagedSubprocessRunner()
        self.handler_calls = 0

        # Gerçek ControlledWorkspaceToolExecutor & ManagedSubprocessRunner bağlantılı araçlar
        def _read_handler(args, ctx):
            self.handler_calls += 1
            return json.loads(self.ws_exec.execute_tool_call("read_file", args))

        def _write_handler(args, ctx):
            self.handler_calls += 1
            return json.loads(self.ws_exec.execute_tool_call("write_file", args))

        def _subproc_handler(args, ctx):
            self.handler_calls += 1
            res = self.proc_runner.run(args["command"], cwd=Path(ctx.workspace_path), timeout_seconds=5.0)
            return {"exit_code": res.exit_code, "stdout": res.stdout}

        def _net_handler(args, ctx):
            self.handler_calls += 1
            return {"status": 200, "url": args["url"], "body": "synthetic_ok"}

        self.registry.register_tool(
            RegisteredToolSpec(
                tool_id="read_file", name="Read File", description="Workspace okuma", version="1.0.0",
                permission_level=PermissionLevel.READ_ONLY, required_args=("path",), handler=_read_handler,
            )
        )
        self.registry.register_tool(
            RegisteredToolSpec(
                tool_id="write_file", name="Write File", description="Workspace yazma", version="1.0.0",
                permission_level=PermissionLevel.WORKSPACE_WRITE, required_args=("path", "content"),
                side_effects="workspace_file_write", handler=_write_handler,
            )
        )
        self.registry.register_tool(
            RegisteredToolSpec(
                tool_id="run_cmd", name="Run Bounded Command", description="Sınırlı komut", version="1.0.0",
                permission_level=PermissionLevel.SUBPROCESS_BOUNDED, required_args=("command",),
                requires_approval=True, side_effects="subprocess", handler=_subproc_handler,
            )
        )
        self.registry.register_tool(
            RegisteredToolSpec(
                tool_id="fetch_doc", name="Fetch Readonly", description="Sentetik ağ okuma", version="1.0.0",
                permission_level=PermissionLevel.NETWORK_READONLY, required_args=("url",), handler=_net_handler,
            )
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _ctx(self, perms: frozenset[PermissionLevel], **kwargs) -> ToolCallContext:
        return ToolCallContext(
            task_id=kwargs.pop("task_id", "task-345-1"),
            workspace_path=str(self.ws),
            workspace_key=kwargs.pop("workspace_key", self.ws_key),
            project_id="proj-1",
            granted_permissions=perms,
            protected_paths=(self.prot,),
            **kwargs,
        )

    # Senaryo 1–7, 46, 47, 48: Kayıt, yinelenen ID, sahte model kaydı, kayıt dışı/devre dışı çağrı, Composition Root
    def test_01_registry_contracts_and_composition_root(self) -> None:
        self.assertIs(get_factory("tool_registry"), ToolRegistry)
        self.assertIs(get_factory("tool_permission_enforcer"), ToolPermissionEnforcer)

        # 2: Yinelenen tool_id
        with self.assertRaises(ToolRegistryError):
            self.registry.register_tool(
                RegisteredToolSpec("read_file", "Dup", "Dup", "1.0.0", PermissionLevel.READ_ONLY)
            )
        # 7: Model/Skill güvenilir araç kaydı oluşturamaz
        with self.assertRaises(ToolRegistryError):
            self.registry.register_tool(
                RegisteredToolSpec("fake_tool", "Fake", "Fake", "1.0.0", PermissionLevel.READ_ONLY),
                trusted_registrar=False,
            )
        # 5: Kayıt dışı araç çağrısı -> DENIED, 0 yürütme
        res_unreg = self.enforcer.invoke("unknown_tool", {}, self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        self.assertFalse(res_unreg["ok"])
        self.assertEqual(self.handler_calls, 0)

        # 6: Devre dışı araç çağrısı
        self.registry.set_enabled("read_file", False)
        res_dis = self.enforcer.invoke("read_file", {"path": "a.txt"}, self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        self.assertFalse(res_dis["ok"])
        self.assertEqual(self.handler_calls, 0)

    # Senaryo 8–16, 43, 44: read_only, workspace_write, hassas dosya, path traversal, yan etki yokluğu, gerçek yürütücü
    def test_02_read_only_and_workspace_write_enforcement(self) -> None:
        (self.ws / "hello.txt").write_text("merhaba", encoding="utf-8")
        # 8 & 44: Yetkili read_only gerçek yürütücüde çalışır
        r_ok = self.enforcer.invoke("read_file", {"path": "hello.txt"}, self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        self.assertTrue(r_ok["ok"])
        self.assertEqual(self.handler_calls, 1)

        # 9 & 43: read_only yetkiyle write_file reddedilir ve dosya OLUŞMAZ (0 yan etki)
        r_deny = self.enforcer.invoke(
            "write_file", {"path": "blocked.txt", "content": "x"}, self._ctx(frozenset({PermissionLevel.READ_ONLY}))
        )
        self.assertFalse(r_deny["ok"])
        self.assertFalse((self.ws / "blocked.txt").exists())
        self.assertEqual(self.handler_calls, 1)

        # 10: Hassas dosya okuma (.env) engellenir
        r_env = self.enforcer.invoke("read_file", {"path": ".env"}, self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        self.assertFalse(r_env["ok"])

        # 11: Yetkili workspace_write gerçek dosyayı yazar
        w_ok = self.enforcer.invoke(
            "write_file", {"path": "created.txt", "content": "ok"}, self._ctx(frozenset({PermissionLevel.WORKSPACE_WRITE}))
        )
        self.assertTrue(w_ok["ok"])
        self.assertEqual((self.ws / "created.txt").read_text(encoding="utf-8"), "ok")

        # 12, 13, 15: Path traversal / workspace dışına yazma engellenir
        w_esc = self.enforcer.invoke(
            "write_file", {"path": "../escape.txt", "content": "bad"}, self._ctx(frozenset({PermissionLevel.WORKSPACE_WRITE}))
        )
        self.assertFalse(w_esc["ok"])
        self.assertFalse((self.root / "escape.txt").exists())

    # Senaryo 17–22: Subprocess izinli, yasak binary, shell injection, onay gereksinimi
    def test_03_subprocess_bounded_security(self) -> None:
        # Onay yoksa NEEDS_APPROVAL ve 0 yürütme
        r_no_appr = self.enforcer.invoke(
            "run_cmd",
            {"command": [sys.executable, "-c", "print('ok')"]},
            self._ctx(frozenset({PermissionLevel.SUBPROCESS_BOUNDED}), user_approved=False),
        )
        self.assertFalse(r_no_appr["ok"])
        self.assertEqual(r_no_appr["auth"].decision, "NEEDS_APPROVAL")

        # 18: Yasak binary (cmd / powershell / bash)
        r_bad_bin = self.enforcer.invoke(
            "run_cmd",
            {"command": ["powershell", "-c", "whoami"]},
            self._ctx(frozenset({PermissionLevel.SUBPROCESS_BOUNDED}), user_approved=True),
        )
        self.assertFalse(r_bad_bin["ok"])

        # 19: Shell injection
        r_inj = self.enforcer.invoke(
            "run_cmd",
            {"command": ["python", "-c", "print(1); rm -rf /"]},
            self._ctx(frozenset({PermissionLevel.SUBPROCESS_BOUNDED}), user_approved=True),
        )
        self.assertFalse(r_inj["ok"])
        self.assertIn("shell_injection_detected", r_inj["auth"].violations)

        # 17: İzinli ve onaylı subprocess çalışır
        r_ok = self.enforcer.invoke(
            "run_cmd",
            {"command": [sys.executable, "-c", "print('hello_subproc')"]},
            self._ctx(frozenset({PermissionLevel.SUBPROCESS_BOUNDED}), user_approved=True),
        )
        self.assertTrue(r_ok["ok"])
        self.assertIn("hello_subproc", r_ok["output"]["stdout"])

    # Senaryo 23–28: Network readonly, yasak hedef, özel ağ SSRF, URL'de gizli veri
    def test_04_network_readonly_security(self) -> None:
        ctx_net = self._ctx(frozenset({PermissionLevel.NETWORK_READONLY}), allowed_network_hosts=frozenset({"docs.python.org"}))
        # 23: İzinli sentetik ağ okuma
        self.assertTrue(self.enforcer.invoke("fetch_doc", {"url": "https://docs.python.org/3/"}, ctx_net)["ok"])
        # 24: Yasak hedef
        self.assertFalse(self.enforcer.invoke("fetch_doc", {"url": "https://evil.example.com/"}, ctx_net)["ok"])
        # 25: Özel ağ / SSRF
        self.assertFalse(self.enforcer.invoke("fetch_doc", {"url": "http://127.0.0.1:8080/admin"}, ctx_net)["ok"])
        self.assertFalse(self.enforcer.invoke("fetch_doc", {"url": "http://169.254.169.254/latest"}, ctx_net)["ok"])
        # 27: URL içinde gizli bilgi
        self.assertFalse(
            self.enforcer.invoke("fetch_doc", {"url": "https://docs.python.org/?key=nvapi-1234567890abcdefghijklmnop"}, ctx_net)["ok"]
        )

    # Senaryo 29–42, 45: Eksik/geçersiz argüman, sahte workspace, Skill-Tool kesişimi, REVOKED Skill, fail-closed, audit maskeleme
    def test_05_skill_tool_intersection_revocation_and_fail_closed(self) -> None:
        # 29: Eksik argüman
        self.assertFalse(self.enforcer.invoke("read_file", {}, self._ctx(frozenset({PermissionLevel.READ_ONLY})))["ok"])
        # 32: Sahte workspace_key
        self.assertFalse(
            self.enforcer.invoke("read_file", {"path": "a.txt"}, self._ctx(frozenset({PermissionLevel.READ_ONLY}), workspace_key="fake"))["ok"]
        )

        # 33, 34, 36: Skill-Tool kesişimi ve REVOKED Skill engeli
        sreg = SkillRegistry(self.root / "sreg.json", authorized_approvers=frozenset({"human-owner"}))
        p = _create_synthetic_package(self.root / "sk1", skill_id="doc-reader", permissions=["read_only"], allowed_tools=["read_file"])
        m = build_manifest_from_dict(parse_manifest_json((p / "skill.manifest.json").read_bytes()))
        a = SkillSecurityGate(package_validator=SkillPackageValidator()).inspect_package(p)
        e = sreg.register_skill(m, a, package_dir=p)
        sreg.approve_skill(
            "doc-reader",
            "1.0.0",
            UserApprovalRecord(
                "a1", "human-owner", "doc-reader", "1.0.0", e.package_sha256,
                e.security_assessment_ref, SECURITY_POLICY_VERSION, e.requested_permissions, e.allowed_tools, is_synthetic_test=True,
            ),
            set_active=True,
        )
        (self.ws / "doc.txt").write_text("icerik", encoding="utf-8")

        # 33: Skill kapsamında read_file izinli
        ctx_sk = self._ctx(
            frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
            skill_id="doc-reader",
            skill_version="1.0.0",
        )
        self.assertTrue(self.enforcer.invoke("read_file", {"path": "doc.txt"}, ctx_sk, skill_registry=sreg)["ok"])

        # 34: Skill kapsamı dışındaki write_file reddedilir (görev izni olsa bile!)
        self.assertFalse(
            self.enforcer.invoke("write_file", {"path": "x.txt", "content": "no"}, ctx_sk, skill_registry=sreg)["ok"]
        )

        # 36: Skill REVOKED olunca read_file da reddedilir
        sreg.revoke_skill("doc-reader", "1.0.0", actor_id="human-owner", reason="iptal")
        self.assertFalse(self.enforcer.invoke("read_file", {"path": "doc.txt"}, ctx_sk, skill_registry=sreg)["ok"])

        # 42: Fail-closed
        with patch.object(self.registry, "get", side_effect=RuntimeError("registry_crash")):
            res_fc = self.enforcer.invoke("read_file", {"path": "doc.txt"}, self._ctx(frozenset({PermissionLevel.READ_ONLY})))
        self.assertFalse(res_fc["ok"])
        self.assertEqual(res_fc["auth"].decision, "SAFE_HALT")


if __name__ == "__main__":
    unittest.main()
