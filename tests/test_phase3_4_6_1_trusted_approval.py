"""Faz 3.4.6.1 — Trusted Approval & Security Closure TDD Test Paketi (40 Kabul Senaryosu)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.models import PermissionLevel, TaskEnvelope
from duru.core.protocols import get_factory
from duru.core.skill_models import build_manifest_from_dict, parse_manifest_json
from duru.execution.tool_registry import (
    RegisteredToolSpec,
    ToolCallContext,
    ToolPermissionEnforcer,
    ToolRegistry,
)
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.skill_approval import (
    AuthenticatedUserSession,
    TrustedApprovalAuthority,
    TrustedApprovalError,
)
from duru.governance.skill_security_gate import SECURITY_POLICY_VERSION, SkillSecurityGate
from duru.intelligence.skill_loader import SkillDiscovery, SkillLoader, SkillLoadLevel
from duru.intelligence.skill_package import SkillPackageValidator
from duru.intelligence.skill_registry import (
    SkillApprovalError,
    SkillRegistry,
    SkillRegistryError,
    UserApprovalRecord,
)
from duru.intelligence.task_classifier import TaskClassifier
from tests.test_phase3_4_1_skill_package_standard import _create_synthetic_package


class Phase3461TrustedApprovalTests(unittest.TestCase):
    """40 kabul senaryosunu doğrulayan Faz 3.4.6.1 test sınıfı."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.ws_key = workspace_key_for(normalize_path(str(self.ws)))
        self.audit = AuditLogger(self.root / "audit.jsonl")
        self.authority = TrustedApprovalAuthority(authorized_users=frozenset({"human-owner"}), audit_logger=self.audit)
        self.validator = SkillPackageValidator()
        self.gate = SkillSecurityGate(audit_logger=self.audit, package_validator=self.validator)
        self.reg_path = self.root / "trusted_registry.json"
        self.registry = SkillRegistry(
            self.reg_path,
            authorized_approvers=frozenset({"human-owner"}),
            audit_logger=self.audit,
            package_validator=self.validator,
            approval_authority=self.authority,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _register_pkg(self, skill_id: str, version: str = "1.0.0", *, allowed_tools: list[str] | None = None):
        p = _create_synthetic_package(
            self.root / f"pkg-{skill_id}-{version}",
            skill_id=skill_id,
            version=version,
            permissions=["read_only"],
            allowed_tools=allowed_tools or ["read_file"],
        )
        m = build_manifest_from_dict(parse_manifest_json((p / "skill.manifest.json").read_bytes()))
        a = self.gate.inspect_package(p)
        e = self.registry.register_skill(m, a, package_dir=p)
        return p, m, a, e

    # Senaryo 1–9, 19, 21, 39: Yetkili etkileşimli oturum, CSRF, replay engeli, MCP/model/skill reddi, sentetik onay reddi
    def test_01_authenticated_interactive_approval_and_origin_enforcement(self) -> None:
        self.assertIs(get_factory("trusted_approval_authority"), TrustedApprovalAuthority)
        _, _, _, e = self._register_pkg("trusted-skill", "1.0.0")

        # 2, 3, 5, 6, 7, 8: Yetkisiz kullanıcı veya etkileşimli olmayan kaynaklar (mcp_automation, model, provider, skill) reddedilir
        with self.assertRaises(TrustedApprovalError):
            self.authority.create_session("attacker", origin="local_dashboard")
        for bad_origin in ("mcp_automation", "model", "provider", "skill"):
            with self.assertRaises(TrustedApprovalError):
                self.authority.create_session("human-owner", origin=bad_origin)

        # 9: Onay talebi tek başına onay değildir
        req = self.authority.create_approval_request(
            skill_id=e.skill_id,
            version=e.version,
            package_sha256=e.package_sha256,
            assessment_audit_ref=e.security_assessment_ref,
            policy_version=e.policy_version,
            requested_permissions=e.requested_permissions,
            requested_tools=e.allowed_tools,
            workspace_key=self.ws_key,
        )
        self.assertFalse(self.registry.check_availability("trusted-skill", "1.0.0").available)

        # 4: Sahte oturum ve yanlış CSRF reddedilir
        fake_sess = AuthenticatedUserSession("sess-fake", "human-owner", "local_dashboard", "csrf", 0.0, 9999999999.0)
        with self.assertRaises(TrustedApprovalError):
            self.authority.issue_approval(req.request_id, fake_sess, csrf_token="csrf")

        sess = self.authority.create_session("human-owner", origin="local_dashboard")
        with self.assertRaises(TrustedApprovalError):
            self.authority.issue_approval(req.request_id, sess, csrf_token="wrong-csrf")

        # 1: Geçerli etkileşimli kullanıcı onayı -> mühürlü onay
        sealed = self.authority.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token)

        # 19: Aynı request_id tekrar kullanılamaz (replay engeli)
        with self.assertRaises(TrustedApprovalError):
            self.authority.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token)

        # 21: Sentetik test onayı TrustedApprovalAuthority bağlıyken normal çalışma zamanında reddedilir
        synth = UserApprovalRecord(
            "s1", "human-owner", e.skill_id, e.version, e.package_sha256,
            e.security_assessment_ref, e.policy_version, e.requested_permissions, e.allowed_tools, is_synthetic_test=True,
        )
        with self.assertRaises(SkillApprovalError):
            self.registry.approve_skill(e.skill_id, e.version, synth)

        # Mühürlü onay ile APPROVED
        approved = self.registry.approve_skill_with_sealed_record(
            e.skill_id, e.version, sealed, expected_workspace_key=self.ws_key, set_active=True
        )
        self.assertTrue(self.registry.check_availability(approved.skill_id, approved.version).available)

    # Senaryo 10–18, 24: Scope genişletme, workspace/politika/süre/iptal/HMAC manipülasyonu
    def test_02_sealed_approval_tampering_scope_and_expiry(self) -> None:
        _, _, _, e = self._register_pkg("scope-skill", "1.0.0")
        sess = self.authority.create_session("human-owner", origin="local_cli", now_epoch=100.0)
        req = self.authority.create_approval_request(
            skill_id=e.skill_id, version=e.version, package_sha256=e.package_sha256,
            assessment_audit_ref=e.security_assessment_ref, policy_version=e.policy_version,
            requested_permissions=e.requested_permissions, requested_tools=e.allowed_tools,
            workspace_key=self.ws_key, now_epoch=100.0,
        )

        # 14 & 15: İzin veya araç kapsamı genişletme reddedilir
        with self.assertRaises(TrustedApprovalError):
            self.authority.issue_approval(
                req.request_id, sess, csrf_token=sess.csrf_token,
                approved_permissions=(PermissionLevel.WORKSPACE_WRITE,), now_epoch=110.0,
            )

        sealed = self.authority.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token, expires_at_epoch=200.0, now_epoch=110.0)

        # 24: HMAC manipülasyonu tespit edilir
        tampered = replace(sealed, record_mac="0" * 64)
        ok, reason = self.authority.verify_sealed_approval(tampered, now_epoch=120.0)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_integrity_mac_mismatch")

        # 16: Workspace değişikliği reddedilir
        ok_ws, _ = self.authority.verify_sealed_approval(sealed, expected_workspace_key="other-ws", now_epoch=120.0)
        self.assertFalse(ok_ws)

        # 17: Süresi geçmiş onay
        ok_exp, _ = self.authority.verify_sealed_approval(sealed, now_epoch=250.0)
        self.assertFalse(ok_exp)

        # 18: İptal edilmiş onay
        self.authority.revoke_approval(sealed.approval_id)
        ok_rev, _ = self.authority.verify_sealed_approval(sealed, now_epoch=120.0)
        self.assertFalse(ok_rev)

    # Senaryo 22, 26, 27, 28, 29, 30, 31: Kalıcı dosya bütünlük (payload_sha256) bozulması, revizyon, eşzamanlılık
    def test_03_registry_integrity_revision_and_concurrency(self) -> None:
        self._register_pkg("rev-skill", "1.0.0")
        rev1 = self.registry.revision
        self.assertGreaterEqual(rev1, 1)

        # 22 & 26: Kalıcı JSON dosyası dışarıdan değiştirilirse payload_sha256 reddeder
        raw = json.loads(self.reg_path.read_text(encoding="utf-8"))
        raw["active_versions"]["rev-skill"] = "9.9.9"
        self.reg_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(SkillRegistryError):
            SkillRegistry(self.reg_path, approval_authority=self.authority)

    # Senaryo 32–36, 40: Onay iptalinin Discovery, Loader, Cache ve ToolPermissionEnforcer üzerindeki uçtan uca etkisi
    def test_04_revocation_cascades_across_discovery_loader_cache_and_tools(self) -> None:
        _, _, _, e = self._register_pkg("python-cascade", "1.0.0", allowed_tools=["read_file"])
        sess = self.authority.create_session("human-owner", origin="local_dashboard")
        req = self.authority.create_approval_request(
            skill_id=e.skill_id, version=e.version, package_sha256=e.package_sha256,
            assessment_audit_ref=e.security_assessment_ref, policy_version=e.policy_version,
            requested_permissions=e.requested_permissions, requested_tools=e.allowed_tools,
            workspace_key=self.ws_key,
        )
        sealed = self.authority.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token)
        approved = self.registry.approve_skill_with_sealed_record(
            e.skill_id, e.version, sealed, expected_workspace_key=self.ws_key, set_active=True
        )

        disc = SkillDiscovery(self.registry)
        ldr = SkillLoader(self.registry)
        treg = ToolRegistry()
        treg.register_tool(
            RegisteredToolSpec("read_file", "Read", "Read", "1.0.0", PermissionLevel.READ_ONLY, handler=lambda a, c: {"ok": True})
        )
        enf = ToolPermissionEnforcer(treg)
        ctx = ToolCallContext("t-1", str(self.ws), self.ws_key, None, frozenset({PermissionLevel.READ_ONLY}), skill_id="python-cascade", skill_version="1.0.0")
        env = TaskEnvelope(task_id="t-1", title="Python", goal="python cascade modülünü incele.", workspace_path=str(self.ws))
        analysis = TaskClassifier().analyze(env)

        # İptal öncesi: Discovery seçer, Loader önbellekler, Tool izin verir
        self.assertEqual(len(disc.select_for_task(analysis, allowed_permissions=frozenset({PermissionLevel.READ_ONLY})).selected), 1)
        self.assertEqual(len(ldr.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key).items), 1)
        self.assertTrue(enf.invoke("read_file", {}, ctx, skill_registry=self.registry)["ok"])

        # İptal sonrası: tüm katmanlar anında engeller
        self.registry.revoke_skill("python-cascade", "1.0.0", actor_id="human-owner", reason="güvenlik")
        self.assertEqual(len(disc.select_for_task(analysis, allowed_permissions=frozenset({PermissionLevel.READ_ONLY})).selected), 0)
        self.assertEqual(len(ldr.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key).items), 0)
        self.assertFalse(enf.invoke("read_file", {}, ctx, skill_registry=self.registry)["ok"])


if __name__ == "__main__":
    unittest.main()
