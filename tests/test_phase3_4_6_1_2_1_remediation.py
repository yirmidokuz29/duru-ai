"""Faz 3.4.6.1.2.1 — Security Hardening Acceptance Remediation TDD Test Suite.

Kapsam:
    1. Registry Head zorunluluğu (eksik/silinmiş/değiştirilmiş head -> fail-closed).
    2. Gerçek Single-Writer (kilit altında disk revizyon doğrulaması, 2 bağımsız örnek/süreç).
    3. Dashboard kalıcı PIN yapılandırması ve zorunlu onay kapsamı doğrulaması.
    4. S41 koordineli Registry+Head rollback güvenli alternatif politikası (yeniden onay zorunluluğu).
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

import duru.operations  # noqa: F401
from duru.core.models import PermissionLevel
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import workspace_key_for
from duru.governance.skill_approval import DpapiKeyProvider, TrustedApprovalAuthority
from duru.governance.skill_security_gate import (
    SECURITY_POLICY_VERSION,
    SkillQuarantineState,
    SkillSecurityGate,
)
from duru.intelligence.skill_package import SkillPackageValidator
from duru.intelligence.skill_registry import SkillRegistry, SkillRegistryError
from duru.interfaces.dashboard.server import DashboardServer
from tests import test_phase5_2_plans as plan_test
from tests.test_phase3_4_6_1_2_security_hardening import _create_valid_skill_package


class TestPhase346121Remediation(unittest.TestCase):
    """Bağımsız denetim bulgularının giderilmesini doğrulayan TDD paketi."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.audit = AuditLogger(self.root / "audit.jsonl")
        self.key_path = self.root / "secure" / "trusted_key.dpapi"
        self.replay_path = self.root / "secure" / "replay_store.json"
        self.reg_path = self.root / "registry" / "skills_registry.json"
        self.head_path = self.root / "secure" / "registry_head.json"
        self.pin_store_path = self.root / "secure" / "dashboard_pins.json"
        self.ws_dir = self.root / "workspace"
        self.ws_dir.mkdir(parents=True, exist_ok=True)
        self.ws_key = workspace_key_for(str(self.ws_dir.resolve()))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_authority(self) -> TrustedApprovalAuthority:
        kp = DpapiKeyProvider(self.key_path, environment="staging", audit_logger=self.audit)
        return TrustedApprovalAuthority(
            authorized_users=frozenset({"human-owner"}),
            key_provider=kp,
            replay_store_path=self.replay_path,
            audit_logger=self.audit,
        )

    def _make_registry(
        self,
        auth: TrustedApprovalAuthority,
        *,
        require_reapproval_on_load: bool = False,
    ) -> SkillRegistry:
        return SkillRegistry(
            self.reg_path,
            authorized_approvers=frozenset({"human-owner"}),
            audit_logger=self.audit,
            package_validator=SkillPackageValidator(),
            approval_authority=auth,
            head_path=self.head_path,
            require_reapproval_on_load=require_reapproval_on_load,
        )

    def _register_and_approve(self, reg: SkillRegistry, auth: TrustedApprovalAuthority, skill_id: str = "safe-rem", version: str = "1.0.0"):
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs", skill_id, version)
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assessment = gate.inspect_package(pkg_dir)
        reg.register_skill(manifest, assessment, package_dir=pkg_dir)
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
        approved = reg.approve_skill_with_sealed_record(
            manifest.skill_id, manifest.version, sealed, expected_workspace_key=self.ws_key, set_active=True
        )
        return pkg_dir, manifest, assessment, req, approved

    # =========================================================================
    # 1. REGISTRY HEAD ZORUNLULUĞU
    # =========================================================================

    def test_r01_missing_head_with_existing_registry_fail_closed(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        self.assertTrue(self.reg_path.is_file())
        self.assertTrue(self.head_path.is_file())
        # Head silindiğinde fail-closed olmalı, boş registry oluşturmamalı
        self.head_path.unlink()
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)
        self.assertTrue(self.reg_path.is_file())

    def test_r02_initial_bootstrap_without_registry_and_head_succeeds(self) -> None:
        auth = self._make_authority()
        self.assertFalse(self.reg_path.exists())
        self.assertFalse(self.head_path.exists())
        reg = self._make_registry(auth)
        self.assertEqual(reg.revision, 0)

    def test_r03_tampered_head_rejected_fail_closed(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        head = json.loads(self.head_path.read_text(encoding="utf-8"))
        head["revision"] = 999
        self.head_path.write_text(json.dumps(head), encoding="utf-8")
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_r04_deleted_head_with_old_registry_reopen_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _ = self._register_and_approve(reg, auth)
        old_reg_bytes = self.reg_path.read_bytes()
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")
        # Saldırgan head'i silip eski registry'yi geri koyuyor
        self.head_path.unlink()
        self.reg_path.write_bytes(old_reg_bytes)
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    # =========================================================================
    # 2. GERÇEK SINGLE-WRITER (2 BAĞIMSIZ ÖRNEK & 2 SÜREÇ)
    # =========================================================================

    def test_r05_two_independent_registry_instances_cannot_overwrite_each_other(self) -> None:
        auth = self._make_authority()
        reg_a = self._make_registry(auth)
        _, manifest, _, _, _ = self._register_and_approve(reg_a, auth, "skill-one", "1.0.0")
        # İkinci bağımsız örnek aynı revizyonda açılıyor
        reg_b = self._make_registry(auth)
        self.assertEqual(reg_a.revision, reg_b.revision)

        # reg_a diski güncelliyor (revision artıyor)
        reg_a.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked-by-a")

        # reg_b eski bellek revizyonuyla yazmaya çalışırsa REDDEDİLMELİ (ezme yok!)
        pkg2, man2 = _create_valid_skill_package(self.root / "pkgs", "skill-two", "1.0.0")
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assess2 = gate.inspect_package(pkg2)
        with self.assertRaises(SkillRegistryError):
            reg_b.register_skill(man2, assess2, package_dir=pkg2)

        # Diskteki revokasyon korunmuş olmalı
        reg_verify = self._make_registry(auth)
        self.assertEqual(reg_verify.get_by_id_version("skill-one", "1.0.0").state, SkillQuarantineState.REVOKED)
        self.assertIsNone(reg_verify.get_by_id_version("skill-two", "1.0.0"))

    def test_r06_independent_process_stale_revision_rejected(self) -> None:
        auth = self._make_authority()
        reg_parent = self._make_registry(auth)
        _, manifest, _, _, _ = self._register_and_approve(reg_parent, auth, "skill-proc", "1.0.0")
        # Alt süreç revizyonu ilerletiyor
        code = (
            "from pathlib import Path\n"
            "from duru.governance.skill_approval import DpapiKeyProvider, TrustedApprovalAuthority\n"
            "from duru.intelligence.skill_registry import SkillRegistry\n"
            f"kp = DpapiKeyProvider(Path(r'{self.key_path}'), environment='staging')\n"
            f"auth = TrustedApprovalAuthority(key_provider=kp, replay_store_path=Path(r'{self.replay_path}'))\n"
            f"reg = SkillRegistry(Path(r'{self.reg_path}'), approval_authority=auth, head_path=Path(r'{self.head_path}'), require_reapproval_on_load=False)\n"
            "reg.revoke_skill('skill-proc', '1.0.0', actor_id='human-owner', reason='child-revoked')\n"
            "print('CHILD_OK')\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        out = subprocess.check_output([sys.executable, "-c", code], env=env, text=True).strip()
        self.assertEqual(out, "CHILD_OK")

        # Parent eski bellek revizyonuyla yazmaya çalıştığında reddedilmeli
        with self.assertRaises(SkillRegistryError):
            reg_parent.deprecate_skill("skill-proc", "1.0.0", actor_id="human-owner", reason="stale-parent")

    # =========================================================================
    # 3. DASHBOARD KALICI PIN & ZORUNLU ONAY KAPSAMI
    # =========================================================================

    def _http_req(self, port: int, method: str, path: str, body: dict | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        hdrs = {"Host": f"127.0.0.1:{port}", "Origin": f"http://127.0.0.1:{port}"}
        if headers:
            hdrs.update(headers)
        raw = b""
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, json.loads(resp_body) if resp_body else {}, resp_headers

    def test_r07_dashboard_pin_persists_across_restart_without_default_pin(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        helpers = plan_test.Phase52Tests()
        helpers.setUp()
        self.addCleanup(helpers.doCleanups)
        orch = helpers.orchestrator()

        srv1 = DashboardServer(
            orch,
            config_path=Path(__file__).resolve().parents[1] / "config" / "providers.toml",
            host="127.0.0.1",
            port=0,
            skill_registry=reg,
            approval_authority=auth,
            pin_store_path=self.pin_store_path,
        )
        # Varsayılan PIN olmamalı
        self.assertFalse(srv1.is_auth_configured)
        srv1.configure_local_pin("human-owner", "UserSet#Pin2026")
        self.assertTrue(srv1.is_auth_configured)
        self.assertTrue(self.pin_store_path.is_file())

        # Yeniden başlatma simülasyonu (yeni DashboardServer örneği)
        srv2 = DashboardServer(
            orch,
            config_path=Path(__file__).resolve().parents[1] / "config" / "providers.toml",
            host="127.0.0.1",
            port=0,
            skill_registry=reg,
            approval_authority=auth,
            pin_store_path=self.pin_store_path,
        )
        self.assertTrue(srv2.is_auth_configured)
        srv2.start()
        self.addCleanup(srv2.stop)

        st_bad, _, _ = self._http_req(
            srv2.port, "POST", "/api/auth/login",
            {"user_id": "human-owner", "pin": "wrong-pin"},
            {"X-Duru-CSRF": srv2.csrf_token},
        )
        self.assertEqual(st_bad, 401)

        st_ok, _, _ = self._http_req(
            srv2.port, "POST", "/api/auth/login",
            {"user_id": "human-owner", "pin": "UserSet#Pin2026"},
            {"X-Duru-CSRF": srv2.csrf_token},
        )
        self.assertEqual(st_ok, 200)

    def test_r08_approve_endpoint_requires_expected_sha_version_and_scope(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs", "scope-skill", "1.0.0")
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assessment = gate.inspect_package(pkg_dir)
        reg.register_skill(manifest, assessment, package_dir=pkg_dir)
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
        helpers = plan_test.Phase52Tests()
        helpers.setUp()
        self.addCleanup(helpers.doCleanups)
        srv = DashboardServer(
            helpers.orchestrator(),
            config_path=Path(__file__).resolve().parents[1] / "config" / "providers.toml",
            host="127.0.0.1",
            port=0,
            skill_registry=reg,
            approval_authority=auth,
            pin_store_path=self.pin_store_path,
        )
        srv.configure_local_pin("human-owner", "UserSet#Pin2026")
        srv.start()
        self.addCleanup(srv.stop)

        _, _, hdrs = self._http_req(
            srv.port, "POST", "/api/auth/login",
            {"user_id": "human-owner", "pin": "UserSet#Pin2026"},
            {"X-Duru-CSRF": srv.csrf_token},
        )
        cookie = hdrs["set-cookie"].split(";", 1)[0]

        # 1. expected_package_sha256 veya expected_version eksikse REDDEDİLMELİ (400)
        st_missing, _, _ = self._http_req(
            srv.port, "POST", "/api/skills/approve",
            {"request_id": req.request_id},
            {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
        )
        self.assertEqual(st_missing, 400)

        # 2. İzin/araç/workspace kapsamı değiştirildiyse REDDEDİLMELİ (409)
        st_scope, _, _ = self._http_req(
            srv.port, "POST", "/api/skills/approve",
            {
                "request_id": req.request_id,
                "expected_package_sha256": manifest.package_sha256,
                "expected_version": manifest.version,
                "expected_permissions": [PermissionLevel.WORKSPACE_WRITE.value],
                "expected_tools": list(manifest.allowed_tools),
                "expected_workspace_key": self.ws_key,
            },
            {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
        )
        self.assertEqual(st_scope, 409)

    # =========================================================================
    # 4. S41 KOORDİNELİ ROLLBACK GÜVENLİ ALTERNATİF POLİTİKASI
    # =========================================================================

    def test_r09_coordinated_rollback_safe_reapproval_policy(self) -> None:
        """TPM/harici sayaç olmadan güvenli alternatif: yeniden yüklemede tüm APPROVED kayıtları
        PENDING_APPROVAL durumuna düşürülür ve yeniden kullanıcı onayı zorunlu kılınır."""
        auth = self._make_authority()
        reg = self._make_registry(auth, require_reapproval_on_load=True)
        _, manifest, _, _, _ = self._register_and_approve(reg, auth, "rollback-skill", "1.0.0")
        reg_snap = self.reg_path.read_bytes()
        head_snap = self.head_path.read_bytes()
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")

        # Saldırgan hem Registry hem Head dosyasını eski geçerli kopyasına döndürüyor
        self.reg_path.write_bytes(reg_snap)
        self.head_path.write_bytes(head_snap)

        # Güvenli yeniden başlatma/kurtarma politikası altında eski APPROVED etkinleştirilmez!
        reg2 = self._make_registry(auth, require_reapproval_on_load=True)
        entry = reg2.get_by_id_version(manifest.skill_id, manifest.version)
        self.assertEqual(entry.state, SkillQuarantineState.PENDING_APPROVAL)
        self.assertIsNone(entry.approval_record)
        self.assertFalse(reg2.check_availability(manifest.skill_id, manifest.version).available)


if __name__ == "__main__":
    unittest.main()
