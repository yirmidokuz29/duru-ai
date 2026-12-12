"""Faz 3.4.6.1.2 — Security Hardening Implementation TDD Acceptance Suite (60 Senaryo).

Kapsam:
    A. Anahtar yönetimi (Senaryo 1-10)
    B. Gerçek kullanıcı onayı (Senaryo 11-25)
    C. Kalıcı kayıt güvenliği (Senaryo 26-35)
    D. Registry ve rollback (Senaryo 36-45)
    E. Single-Writer (Senaryo 46-50)
    F. Bileşen entegrasyonu (Senaryo 51-60)
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root
from duru.core.config import load_config
from duru.core.models import PermissionLevel, RuntimeMode
from duru.core.skill_models import (
    SkillDependencySpec,
    SkillFileEntry,
    SkillPackageManifest,
    build_manifest_from_dict,
    compute_canonical_package_sha256,
    parse_manifest_json,
)
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.tool_registry import (
    RegisteredToolSpec,
    ToolCallContext,
    ToolPermissionEnforcer,
    ToolRegistry,
)
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import workspace_key_for
from duru.governance.skill_approval import (
    DOMAIN_APPROVAL_RECORD,
    DOMAIN_REGISTRY_RECORD,
    DpapiKeyError,
    DpapiKeyProvider,
    SealedApprovalRecord,
    TrustedApprovalAuthority,
    TrustedApprovalError,
    default_production_key_path,
    default_staging_key_path,
)
from duru.governance.skill_security_gate import (
    SECURITY_POLICY_VERSION,
    SkillQuarantineState,
    SkillSecurityGate,
)
from duru.intelligence.skill_loader import SkillDiscovery, SkillLoadLevel, SkillLoader
from duru.intelligence.skill_package import SkillPackageValidator
from duru.intelligence.skill_registry import (
    SkillApprovalError,
    SkillRegistry,
    SkillRegistryError,
    SkillRegistryLockError,
    UserApprovalRecord,
)
from duru.interfaces.dashboard.server import DashboardServer
from tests.test_phase3_4_1_skill_package_standard import _create_synthetic_package
from tests import test_phase5_2_plans as plan_test


def _create_valid_skill_package(
    root: Path,
    skill_id: str = "safe-doc-helper",
    version: str = "1.0.0",
    perms: tuple[PermissionLevel, ...] = (PermissionLevel.READ_ONLY,),
    tools: tuple[str, ...] = ("fs.read_file",),
) -> tuple[Path, SkillPackageManifest]:
    pkg_dir = root / f"{skill_id}-{version}"
    _create_synthetic_package(
        pkg_dir,
        skill_id=skill_id,
        version=version,
        permissions=[p.value for p in perms],
        allowed_tools=list(tools),
    )
    validator = SkillPackageValidator()
    res, _ = validator.validate_directory(pkg_dir)
    assert res.structural_valid and res.files_valid and res.package_hash_valid
    manifest = build_manifest_from_dict(parse_manifest_json((pkg_dir / "skill.manifest.json").read_bytes()))
    return pkg_dir, manifest


class TestPhase34612SecurityHardening(unittest.TestCase):
    """60 Kabul Senaryosu — Faz 3.4.6.1.2 Security Hardening."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.audit = AuditLogger(self.root / "audit.jsonl")
        self.key_path = self.root / "secure" / "trusted_key.dpapi"
        self.replay_path = self.root / "secure" / "replay_store.json"
        self.reg_path = self.root / "registry" / "skills_registry.json"
        self.head_path = self.root / "secure" / "registry_head.json"
        self.ws_dir = self.root / "workspace"
        self.ws_dir.mkdir(parents=True, exist_ok=True)
        self.ws_key = workspace_key_for(str(self.ws_dir.resolve()))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_authority(self, *, key_provider: DpapiKeyProvider | None = None) -> TrustedApprovalAuthority:
        kp = key_provider or DpapiKeyProvider(self.key_path, environment="staging", audit_logger=self.audit)
        return TrustedApprovalAuthority(
            authorized_users=frozenset({"human-owner"}),
            key_provider=kp,
            replay_store_path=self.replay_path,
            audit_logger=self.audit,
        )

    def _make_registry(self, auth: TrustedApprovalAuthority | None = None) -> SkillRegistry:
        return SkillRegistry(
            self.reg_path,
            authorized_approvers=frozenset({"human-owner"}),
            audit_logger=self.audit,
            package_validator=SkillPackageValidator(),
            approval_authority=auth,
            head_path=self.head_path if auth is not None else None,
        )

    def _register_and_approve(
        self,
        reg: SkillRegistry,
        auth: TrustedApprovalAuthority,
        skill_id: str = "safe-doc-helper",
        version: str = "1.0.0",
        perms: tuple[PermissionLevel, ...] = (PermissionLevel.READ_ONLY,),
        tools: tuple[str, ...] = ("fs.read_file",),
    ):
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs", skill_id, version, perms, tools)
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assessment = gate.inspect_package(pkg_dir)
        entry = reg.register_skill(manifest, assessment, package_dir=pkg_dir)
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
            manifest.skill_id,
            manifest.version,
            sealed,
            expected_workspace_key=self.ws_key,
            set_active=True,
        )
        return pkg_dir, manifest, assessment, req, sess, sealed, approved

    # =========================================================================
    # A. ANAHTAR YÖNETİMİ (Senaryo 1 - 10)
    # =========================================================================

    def test_s01_random_256bit_key_generation(self) -> None:
        kp1 = DpapiKeyProvider(self.root / "k1.dpapi", environment="staging")
        kp2 = DpapiKeyProvider(self.root / "k2.dpapi", environment="staging")
        k1, meta1 = kp1.load_or_create_key()
        k2, meta2 = kp2.load_or_create_key()
        self.assertEqual(len(k1), 32)
        self.assertEqual(len(k2), 32)
        self.assertNotEqual(k1, k2)
        self.assertNotEqual(meta1.key_id, meta2.key_id)

    def test_s02_dpapi_key_protection(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        raw_key, meta = kp.load_or_create_key()
        self.assertTrue(self.key_path.is_file())
        file_bytes = self.key_path.read_bytes()
        self.assertNotIn(raw_key, file_bytes)
        self.assertNotIn(raw_key.hex().encode("ascii"), file_bytes)
        self.assertEqual(meta.key_version, 1)

    def test_s03_key_persists_across_restart_process(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        raw_key, meta = kp.load_or_create_key()
        expected_hash = hashlib.sha256(raw_key).hexdigest()
        code = (
            "import hashlib, sys; from pathlib import Path; "
            "from duru.governance.skill_approval import DpapiKeyProvider; "
            f"kp = DpapiKeyProvider(Path(r'{self.key_path}'), environment='staging'); "
            "k, m = kp.load_key(); "
            "print(hashlib.sha256(k).hexdigest() + '|' + m.key_id)"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        out = subprocess.check_output([sys.executable, "-c", code], env=env, text=True).strip()
        self.assertEqual(out, f"{expected_hash}|{meta.key_id}")

    def test_s04_corrupted_dpapi_blob_rejected(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        kp.load_or_create_key()
        data = json.loads(self.key_path.read_text(encoding="utf-8"))
        data["dpapi_blob_b64"] = "AAAA_CORRUPTED_BLOB_AAAA"
        self.key_path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(DpapiKeyError):
            kp.load_key()

    def test_s05_missing_key_fail_closed(self) -> None:
        kp = DpapiKeyProvider(self.root / "nonexistent.dpapi", environment="staging")
        with self.assertRaises(DpapiKeyError):
            kp.load_key()

    def test_s06_key_rotation_invalidates_old_approvals(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        auth1 = self._make_authority(key_provider=kp)
        reg1 = self._make_registry(auth1)
        self._register_and_approve(reg1, auth1)
        kp.rotate_key()
        auth2 = TrustedApprovalAuthority(
            authorized_users=frozenset({"human-owner"}),
            key_provider=kp,
            audit_logger=self.audit,
        )
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth2)

    def test_s07_key_path_outside_workspace_and_protected(self) -> None:
        staging_p = default_staging_key_path()
        self.assertNotIn(self.ws_dir.resolve(), staging_p.parents)
        self.assertIn("staging", str(staging_p).lower())

    def test_s08_key_never_leaks_to_audit_or_repr(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging", audit_logger=self.audit)
        raw_key, _ = kp.load_or_create_key()
        auth = self._make_authority(key_provider=kp)
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        audit_text = (self.root / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(raw_key.hex(), audit_text)
        self.assertNotIn(raw_key.hex(), repr(kp))
        self.assertNotIn(raw_key.hex(), repr(auth))

    def test_s09_dpapi_failure_no_plaintext_fallback(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging", _force_dpapi_failure=True)
        with self.assertRaises(DpapiKeyError):
            kp.load_or_create_key()
        self.assertFalse(self.key_path.exists())

    def test_s10_staging_and_production_key_paths_separated(self) -> None:
        sp = default_staging_key_path()
        pp = default_production_key_path()
        self.assertNotEqual(sp, pp)
        self.assertIn("staging", str(sp).lower())
        self.assertIn("production", str(pp).lower())

    # =========================================================================
    # B. GERÇEK KULLANICI ONAYI (Senaryo 11 - 25)
    # =========================================================================

    def _start_dashboard(self, reg: SkillRegistry, auth: TrustedApprovalAuthority, pin: str = "MyStr0ng!Pin99"):
        helpers = plan_test.Phase52Tests()
        helpers.setUp()
        self.addCleanup(helpers.doCleanups)
        orch = helpers.orchestrator()
        srv = DashboardServer(
            orch,
            config_path=Path(__file__).resolve().parents[1] / "config" / "providers.toml",
            host="127.0.0.1",
            port=0,
            skill_registry=reg,
            approval_authority=auth,
            runtime_mode=RuntimeMode.TEST,
        )
        srv.configure_local_pin("human-owner", pin)
        srv.start()
        self.addCleanup(srv.stop)
        return srv

    def _http_req(
        self,
        port: int,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict, dict[str, str]]:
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

    def _login_dashboard(self, srv: DashboardServer, pin: str = "MyStr0ng!Pin99") -> str:
        status, data, hdrs = self._http_req(
            srv.port,
            "POST",
            "/api/auth/login",
            {"user_id": "human-owner", "pin": pin},
            {"X-Duru-CSRF": srv.csrf_token},
        )
        self.assertEqual(status, 200, data)
        cookie = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return cookie.split(";", 1)[0]

    def test_s11_real_dashboard_approval_path(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs")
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
        srv = self._start_dashboard(reg, auth)
        cookie = self._login_dashboard(srv)

        st_get, data_get, _ = self._http_req(
            srv.port, "GET", "/api/skills/approval-requests", headers={"Cookie": cookie}
        )
        self.assertEqual(st_get, 200)
        self.assertEqual(len(data_get["requests"]), 1)
        self.assertEqual(data_get["requests"][0]["package_sha256"], manifest.package_sha256)

        st_app, data_app, _ = self._http_req(
            srv.port,
            "POST",
            "/api/skills/approve",
            {
                "request_id": req.request_id,
                "expected_package_sha256": manifest.package_sha256,
                "expected_version": manifest.version,
                "set_active": True,
            },
            {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
        )
        self.assertEqual(st_app, 200, data_app)
        self.assertTrue(data_app["ok"])
        self.assertTrue(reg.check_availability(manifest.skill_id, manifest.version).available)

    def test_s12_unauthenticated_http_request_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        srv = self._start_dashboard(reg, auth)
        st, _, _ = self._http_req(srv.port, "GET", "/api/skills/approval-requests")
        self.assertEqual(st, 401)
        st2, _, _ = self._http_req(
            srv.port, "POST", "/api/skills/approve", {"request_id": "req-1"}, {"X-Duru-CSRF": srv.csrf_token}
        )
        self.assertEqual(st2, 401)

    def test_s13_forged_session_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        srv = self._start_dashboard(reg, auth)
        st, _, _ = self._http_req(
            srv.port,
            "POST",
            "/api/skills/approve",
            {"request_id": "req-1"},
            {"X-Duru-CSRF": srv.csrf_token, "Cookie": "duru_session=forged-sess-999"},
        )
        self.assertEqual(st, 401)

    def test_s14_invalid_host_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        srv = self._start_dashboard(reg, auth)
        st, _, _ = self._http_req(
            srv.port, "GET", "/api/skills/approval-requests", headers={"Host": "evil.attacker.com"}
        )
        self.assertEqual(st, 403)

    def test_s15_invalid_origin_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        srv = self._start_dashboard(reg, auth)
        st, _, _ = self._http_req(
            srv.port, "GET", "/api/skills/approval-requests", headers={"Origin": "https://evil.attacker.com"}
        )
        self.assertEqual(st, 403)

    def test_s16_invalid_csrf_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        srv = self._start_dashboard(reg, auth)
        cookie = self._login_dashboard(srv)
        st, _, _ = self._http_req(
            srv.port,
            "POST",
            "/api/skills/approve",
            {"request_id": "req-1"},
            {"X-Duru-CSRF": "wrong-csrf", "Cookie": cookie},
        )
        self.assertEqual(st, 403)

    def test_s17_expired_session_rejected(self) -> None:
        auth = self._make_authority()
        req = auth.create_approval_request(
            skill_id="s1", version="1.0.0", package_sha256="a" * 64,
            assessment_audit_ref="ref1", policy_version=SECURITY_POLICY_VERSION,
            requested_permissions=(PermissionLevel.READ_ONLY,), requested_tools=("fs.read_file",),
            workspace_key=self.ws_key, now_epoch=1000.0,
        )
        sess = auth.create_session("human-owner", origin="local_dashboard", ttl_seconds=10.0, now_epoch=1000.0)
        with self.assertRaises(TrustedApprovalError):
            auth.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token, now_epoch=1020.0)

    def test_s18_model_approval_attempt_rejected(self) -> None:
        auth = self._make_authority()
        with self.assertRaises(TrustedApprovalError):
            auth.create_session("human-owner", origin="model")

    def test_s19_provider_approval_attempt_rejected(self) -> None:
        auth = self._make_authority()
        with self.assertRaises(TrustedApprovalError):
            auth.create_session("human-owner", origin="provider")

    def test_s20_mcp_automation_approval_attempt_rejected(self) -> None:
        auth = self._make_authority()
        with self.assertRaises(TrustedApprovalError):
            auth.create_session("human-owner", origin="mcp_automation")

    def test_s21_spoofed_origin_param_ignored_on_dashboard(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs")
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assessment = gate.inspect_package(pkg_dir)
        reg.register_skill(manifest, assessment, package_dir=pkg_dir)
        req = auth.create_approval_request(
            skill_id=manifest.skill_id, version=manifest.version, package_sha256=manifest.package_sha256,
            assessment_audit_ref=assessment.audit_ref, policy_version=SECURITY_POLICY_VERSION,
            requested_permissions=manifest.requested_permissions, requested_tools=manifest.allowed_tools,
            workspace_key=self.ws_key,
        )
        srv = self._start_dashboard(reg, auth)
        cookie = self._login_dashboard(srv)
        st, data, _ = self._http_req(
            srv.port,
            "POST",
            "/api/skills/approve",
            {
                "request_id": req.request_id,
                "origin": "mcp_automation",  # client tries to spoof origin
                "expected_package_sha256": manifest.package_sha256,
                "expected_version": manifest.version,
            },
            {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
        )
        self.assertEqual(st, 200, data)
        entry = reg.get_by_id_version(manifest.skill_id, manifest.version)
        self.assertEqual(entry.approval_record.origin, "local_dashboard")

    def test_s22_displayed_scope_mismatch_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs")
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assessment = gate.inspect_package(pkg_dir)
        reg.register_skill(manifest, assessment, package_dir=pkg_dir)
        req = auth.create_approval_request(
            skill_id=manifest.skill_id, version=manifest.version, package_sha256=manifest.package_sha256,
            assessment_audit_ref=assessment.audit_ref, policy_version=SECURITY_POLICY_VERSION,
            requested_permissions=manifest.requested_permissions, requested_tools=manifest.allowed_tools,
            workspace_key=self.ws_key,
        )
        srv = self._start_dashboard(reg, auth)
        cookie = self._login_dashboard(srv)
        st, _, _ = self._http_req(
            srv.port,
            "POST",
            "/api/skills/approve",
            {
                "request_id": req.request_id,
                "expected_package_sha256": "0" * 64,  # mismatch!
                "expected_version": manifest.version,
            },
            {"X-Duru-CSRF": srv.csrf_token, "Cookie": cookie},
        )
        self.assertEqual(st, 409)

    def test_s23_concurrent_request_id_replay_blocked(self) -> None:
        auth = self._make_authority()
        req = auth.create_approval_request(
            skill_id="s1", version="1.0.0", package_sha256="a" * 64,
            assessment_audit_ref="ref1", policy_version=SECURITY_POLICY_VERSION,
            requested_permissions=(PermissionLevel.READ_ONLY,), requested_tools=("fs.read_file",),
            workspace_key=self.ws_key,
        )
        sess = auth.create_session("human-owner", origin="local_dashboard")
        results: list[str] = []
        errors: list[str] = []

        def worker() -> None:
            try:
                rec = auth.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token)
                results.append(rec.approval_id)
            except TrustedApprovalError as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 1)
        self.assertEqual(len(errors), 7)

    def test_s24_restart_request_id_replay_blocked(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        auth1 = self._make_authority(key_provider=kp)
        req = auth1.create_approval_request(
            skill_id="s1", version="1.0.0", package_sha256="a" * 64,
            assessment_audit_ref="ref1", policy_version=SECURITY_POLICY_VERSION,
            requested_permissions=(PermissionLevel.READ_ONLY,), requested_tools=("fs.read_file",),
            workspace_key=self.ws_key,
        )
        sess1 = auth1.create_session("human-owner", origin="local_dashboard")
        auth1.issue_approval(req.request_id, sess1, csrf_token=sess1.csrf_token)

        # Simulate restart with new TrustedApprovalAuthority reading same replay_store_path
        auth2 = self._make_authority(key_provider=kp)
        self.assertTrue(auth2.is_request_consumed(req.request_id))
        sess2 = auth2.create_session("human-owner", origin="local_dashboard")
        with self.assertRaises(TrustedApprovalError):
            auth2.issue_approval(req.request_id, sess2, csrf_token=sess2.csrf_token)

    def test_s25_reuse_after_revocation_blocked(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, req, sess, sealed, _ = self._register_and_approve(reg, auth)
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="security")
        auth.revoke_approval(sealed.approval_id)
        with self.assertRaises(TrustedApprovalError):
            auth.issue_approval(req.request_id, sess, csrf_token=sess.csrf_token)
        ok, reason = auth.verify_sealed_approval(sealed)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_revoked")

    # =========================================================================
    # C. KALICI KAYIT GÜVENLİĞİ (Senaryo 26 - 35)
    # =========================================================================

    def test_s26_valid_sealed_approval_loads_after_restart(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        auth1 = self._make_authority(key_provider=kp)
        reg1 = self._make_registry(auth1)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg1, auth1)

        auth2 = self._make_authority(key_provider=kp)
        reg2 = self._make_registry(auth2)
        avail = reg2.check_availability(manifest.skill_id, manifest.version)
        self.assertTrue(avail.available, avail.reasons)

    def test_s27_unsealed_legacy_approval_rejected(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        auth = self._make_authority(key_provider=kp)
        reg = self._make_registry(auth)
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs")
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assessment = gate.inspect_package(pkg_dir)
        reg.register_skill(manifest, assessment, package_dir=pkg_dir)
        legacy_rec = UserApprovalRecord(
            approval_id="legacy-1",
            approver_id="human-owner",
            skill_id=manifest.skill_id,
            version=manifest.version,
            package_sha256=manifest.package_sha256,
            assessment_audit_ref=assessment.audit_ref,
            policy_version=SECURITY_POLICY_VERSION,
            approved_permissions=manifest.requested_permissions,
            approved_tools=manifest.allowed_tools,
            record_mac=None,
        )
        with self.assertRaises(SkillApprovalError):
            reg.approve_skill(manifest.skill_id, manifest.version, legacy_rec)

    def test_s28_approval_record_tampering_rejected(self) -> None:
        kp = DpapiKeyProvider(self.key_path, environment="staging")
        auth = self._make_authority(key_provider=kp)
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        raw = json.loads(self.reg_path.read_text(encoding="utf-8"))
        raw["entries"][0]["approval_record"]["approver_id"] = "attacker"
        self.reg_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_s29_permission_scope_tampering_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, approved = self._register_and_approve(reg, auth)
        from dataclasses import replace
        tampered = replace(approved.approval_record, approved_permissions=(PermissionLevel.WORKSPACE_WRITE,))
        ok, reason = auth.verify_user_approval_record(tampered)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_integrity_mac_mismatch")

    def test_s30_tool_scope_tampering_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, _, _, _, _, _, approved = self._register_and_approve(reg, auth)
        from dataclasses import replace
        tampered = replace(approved.approval_record, approved_tools=("fs.read_file", "shell.exec"))
        ok, reason = auth.verify_user_approval_record(tampered)
        self.assertFalse(ok)
        self.assertEqual(reason, "approval_integrity_mac_mismatch")

    def test_s31_workspace_scope_tampering_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, _, _, _, _, _, approved = self._register_and_approve(reg, auth)
        ok, reason = auth.verify_user_approval_record(approved.approval_record, expected_workspace_key="other-ws-key")
        self.assertFalse(ok)
        self.assertEqual(reason, "workspace_scope_mismatch")

    def test_s32_skill_version_change_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, _, _, _, _, _, approved = self._register_and_approve(reg, auth)
        from dataclasses import replace
        tampered = replace(approved.approval_record, version="2.0.0")
        ok, _ = auth.verify_user_approval_record(tampered)
        self.assertFalse(ok)

    def test_s33_package_hash_change_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, _, _, _, _, _, approved = self._register_and_approve(reg, auth)
        from dataclasses import replace
        tampered = replace(approved.approval_record, package_sha256="f" * 64)
        ok, _ = auth.verify_user_approval_record(tampered)
        self.assertFalse(ok)

    def test_s34_policy_version_change_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        avail = reg.check_availability(manifest.skill_id, manifest.version, current_policy_version="9.9.9")
        self.assertFalse(avail.available)

    def test_s35_cross_domain_hmac_reuse_rejected(self) -> None:
        auth = self._make_authority()
        payload = {"x": 1, "y": "test"}
        mac_reg = auth.compute_domain_mac(DOMAIN_REGISTRY_RECORD, payload)
        mac_appr = auth.compute_domain_mac(DOMAIN_APPROVAL_RECORD, payload)
        self.assertNotEqual(mac_reg, mac_appr)

    # =========================================================================
    # D. REGISTRY VE ROLLBACK (Senaryo 36 - 45)
    # =========================================================================

    def test_s36_registry_content_tampering_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        raw = json.loads(self.reg_path.read_text(encoding="utf-8"))
        raw["entries"][0]["source"] = "tampered_source"
        self.reg_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_s37_content_and_keyless_hash_tampering_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        raw = json.loads(self.reg_path.read_text(encoding="utf-8"))
        raw["entries"][0]["source"] = "tampered_source"
        raw["payload_sha256"] = "0" * 64  # even if keyless hash is recomputed/changed, registry_mac fails
        self.reg_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_s38_old_registry_file_restore_rollback_detected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        snapshot_v1 = self.reg_path.read_bytes()
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")
        # Attacker restores old registry file while head_path stays at newer revision
        self.reg_path.write_bytes(snapshot_v1)
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_s39_same_revision_different_content_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        head = json.loads(self.head_path.read_text(encoding="utf-8"))
        # Forge a different registry_mac at the same revision in registry file
        raw = json.loads(self.reg_path.read_text(encoding="utf-8"))
        raw["registry_mac"] = "b" * 64
        self.reg_path.write_text(json.dumps(raw), encoding="utf-8")
        self.assertEqual(raw["revision"], head["revision"])
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_s40_revoked_skill_cannot_return_via_old_approved_registry(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        approved_bytes = self.reg_path.read_bytes()
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="compromised")
        self.reg_path.write_bytes(approved_bytes)
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_s41_coordinated_registry_and_head_rollback_documented_boundary(self) -> None:
        """Koordineli Registry + Head birlikte rollback saldırısı (Güvenli Alternatif Politikası).

        TPM/harici monotonik sayaç olmadan bu saldırı yerel dosya sisteminde tek başına
        tespit edilemez; güvenli alternatif olarak `require_reapproval_on_load=True` ile
        kurtarma/yeniden başlatma sonrasında tüm eski APPROVED kayıtları PENDING_APPROVAL
        durumuna düşürülür ve yeniden kullanıcı onayı zorunlu kılınır.
        """
        auth = self._make_authority()
        reg = SkillRegistry(
            self.reg_path,
            authorized_approvers=frozenset({"human-owner"}),
            audit_logger=self.audit,
            package_validator=SkillPackageValidator(),
            approval_authority=auth,
            head_path=self.head_path,
            require_reapproval_on_load=True,
        )
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        reg_snap = self.reg_path.read_bytes()
        head_snap = self.head_path.read_bytes()
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")
        # Coordinated rollback of BOTH files
        self.reg_path.write_bytes(reg_snap)
        self.head_path.write_bytes(head_snap)
        # Under safe re-approval policy, rolled-back APPROVED entries are invalidated!
        reg2 = SkillRegistry(
            self.reg_path,
            authorized_approvers=frozenset({"human-owner"}),
            audit_logger=self.audit,
            package_validator=SkillPackageValidator(),
            approval_authority=auth,
            head_path=self.head_path,
            require_reapproval_on_load=True,
        )
        entry = reg2.get_by_id_version(manifest.skill_id, manifest.version)
        self.assertEqual(entry.state, SkillQuarantineState.PENDING_APPROVAL)
        self.assertIsNone(entry.approval_record)
        self.assertFalse(reg2.check_availability(manifest.skill_id, manifest.version).available)

    def test_s42_key_and_records_replaced_together_rejected_without_trusted_key(self) -> None:
        kp1 = DpapiKeyProvider(self.key_path, environment="staging")
        auth1 = self._make_authority(key_provider=kp1)
        reg1 = self._make_registry(auth1)
        self._register_and_approve(reg1, auth1)
        # Replace key with a new key; old registry cannot be verified by new key
        kp1.rotate_key()
        auth2 = TrustedApprovalAuthority(
            authorized_users=frozenset({"human-owner"}),
            key_provider=kp1,
            audit_logger=self.audit,
        )
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth2)

    def test_s43_partial_registry_tmp_write_recovered_safely(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        tmp_file = self.reg_path.with_suffix(self.reg_path.suffix + ".tmp")
        tmp_file.write_text("{corrupt partial json", encoding="utf-8")
        reg2 = self._make_registry(auth)
        self.assertFalse(tmp_file.exists())
        self.assertTrue(reg2.check_availability(manifest.skill_id, manifest.version).available)

    def test_s44_crash_between_registry_and_head_update_fail_closed(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        # Simulate head stuck at previous revision while registry moved ahead
        old_head = json.loads(self.head_path.read_text(encoding="utf-8"))
        old_head["revision"] = max(0, old_head["revision"] - 1)
        old_head["head_mac"] = auth.compute_domain_mac(
            "DURU_SKILL_REGISTRY_HEAD_V2",
            {k: v for k, v in old_head.items() if k != "head_mac"},
        )
        self.head_path.write_text(json.dumps(old_head), encoding="utf-8")
        with self.assertRaises(SkillRegistryError):
            self._make_registry(auth)

    def test_s45_controlled_backup_restore_invalidates_approvals(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        backup_path = self.root / "backup_registry.json"
        shutil.copy2(self.reg_path, backup_path)
        restored_count = reg.restore_from_backup(backup_path, actor_id="human-owner")
        self.assertEqual(restored_count, 1)
        entry = reg.get_by_id_version(manifest.skill_id, manifest.version)
        self.assertEqual(entry.state, SkillQuarantineState.PENDING_APPROVAL)
        self.assertIsNone(entry.approval_record)
        self.assertFalse(reg.check_availability(manifest.skill_id, manifest.version).available)

    # =========================================================================
    # E. SINGLE-WRITER (Senaryo 46 - 50)
    # =========================================================================

    def test_s46_single_authorized_writer_succeeds(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        self.assertGreaterEqual(reg.revision, 2)
        self.assertTrue(reg.check_availability(manifest.skill_id, manifest.version).available)

    def test_s47_second_process_writer_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        lock_file = self.reg_path.with_suffix(self.reg_path.suffix + ".lock")
        # Hold lock in parent process and spawn child trying to acquire it
        with reg.acquire_writer_lock():
            code = (
                "import sys\nfrom pathlib import Path\n"
                "from duru.intelligence.skill_registry import InterProcessFileLock, SkillRegistryLockError\n"
                f"lk = InterProcessFileLock(Path(r'{lock_file}'))\n"
                "try:\n"
                "    lk.acquire(timeout_seconds=0.1)\n"
                "    print('ACQUIRED')\n"
                "except SkillRegistryLockError:\n"
                "    print('REJECTED')\n"
            )
            env = dict(os.environ)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            out = subprocess.check_output([sys.executable, "-c", code], env=env, text=True).strip()
            self.assertEqual(out, "REJECTED")

    def test_s48_concurrent_approve_and_revoke_serialized(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        errors: list[Exception] = []

        def do_revoke() -> None:
            try:
                reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="race")
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=do_revoke)
        t2 = threading.Thread(target=do_revoke)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        # Exactly one revoke succeeds, the second fails transition
        self.assertEqual(len(errors), 1)
        self.assertEqual(reg.get_by_id_version(manifest.skill_id, manifest.version).state, SkillQuarantineState.REVOKED)

    def test_s49_stale_expected_revision_rejected(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        self._register_and_approve(reg, auth)
        with self.assertRaises(SkillRegistryError):
            reg.assert_expected_revision(reg.revision - 1)

    def test_s50_process_crash_releases_lock_cleanly(self) -> None:
        lock_file = self.reg_path.with_suffix(self.reg_path.suffix + ".lock")
        code = (
            "import os; from pathlib import Path; "
            "from duru.intelligence.skill_registry import InterProcessFileLock; "
            f"lk = InterProcessFileLock(Path(r'{lock_file}')); "
            "lk.acquire(timeout_seconds=1.0); "
            "os._exit(1)"  # simulate hard crash without unlock
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run([sys.executable, "-c", code], env=env)
        self.assertEqual(proc.returncode, 1)
        # Parent should cleanly acquire lock after child crash
        from duru.intelligence.skill_registry import InterProcessFileLock
        lk = InterProcessFileLock(lock_file)
        lk.acquire(timeout_seconds=1.0)
        lk.release()

    # =========================================================================
    # F. BİLEŞEN ENTEGRASYONU (Senaryo 51 - 60)
    # =========================================================================

    def test_s51_skill_discovery_excludes_revoked_skill(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        disc = SkillDiscovery(reg, audit_logger=self.audit)
        self.assertEqual(len(disc.search_metadata(skill_id=manifest.skill_id)), 1)
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")
        self.assertEqual(len(disc.search_metadata(skill_id=manifest.skill_id)), 0)

    def test_s52_skill_loader_blocks_revoked_skill(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, approved = self._register_and_approve(reg, auth)
        loader = SkillLoader(reg, audit_logger=self.audit)
        b1 = loader.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(len(b1.items), 1)
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")
        b2 = loader.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(len(b2.items), 0)

    def test_s53_loader_cache_invalidated_on_revocation(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, approved = self._register_and_approve(reg, auth)
        loader = SkillLoader(reg, audit_logger=self.audit)
        # Populate cache
        b1 = loader.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(len(b1.items), 1)
        b_hit = loader.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertGreaterEqual(b_hit.cache_hits, 1)
        # Revoke -> cache must NOT serve revoked skill
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")
        b_after = loader.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(len(b_after.items), 0)
        self.assertEqual(b_after.cache_hits, 0)

    def test_s54_stale_loaded_skill_bundle_cannot_grant_tool_authority(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, approved = self._register_and_approve(reg, auth)
        loader = SkillLoader(reg, audit_logger=self.audit)
        stale_bundle = loader.load_skills([approved], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertFalse(stale_bundle.execution_authority_granted)
        # Revoke skill after bundle was created
        reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="human-owner", reason="revoked")
        tool_reg = ToolRegistry(audit_logger=self.audit)
        tool_reg.register_tool(
            RegisteredToolSpec(
                tool_id="fs.read_file", name="Read", description="Read file",
                version="1.0.0", permission_level=PermissionLevel.READ_ONLY,
                handler=lambda args, ctx: "ok",
            )
        )
        enforcer = ToolPermissionEnforcer(tool_reg, audit_logger=self.audit)
        ctx = ToolCallContext(
            task_id="t1", workspace_path=str(self.ws_dir), workspace_key=self.ws_key,
            project_id=None, granted_permissions=frozenset({PermissionLevel.READ_ONLY}),
            skill_id=stale_bundle.items[0].skill_id, skill_version=stale_bundle.items[0].version,
        )
        res = enforcer.authorize("fs.read_file", {}, ctx, skill_registry=reg)
        self.assertFalse(res.allowed)

    def test_s55_tool_permission_enforcer_rejects_invalid_approval(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        _, manifest, _, _, _, _, _ = self._register_and_approve(reg, auth)
        tool_reg = ToolRegistry(audit_logger=self.audit)
        tool_reg.register_tool(
            RegisteredToolSpec(
                tool_id="fs.read_file", name="Read", description="Read file",
                version="1.0.0", permission_level=PermissionLevel.READ_ONLY,
                handler=lambda args, ctx: "ok",
            )
        )
        enforcer = ToolPermissionEnforcer(tool_reg, audit_logger=self.audit)
        ctx = ToolCallContext(
            task_id="t2", workspace_path=str(self.ws_dir), workspace_key=self.ws_key,
            project_id=None, granted_permissions=frozenset({PermissionLevel.READ_ONLY}),
            skill_id=manifest.skill_id, skill_version=manifest.version,
            policy_version="9.9.9-invalid",
        )
        res = enforcer.authorize("fs.read_file", {}, ctx, skill_registry=reg)
        self.assertFalse(res.allowed)

    def test_s56_ai_memory_source_identity_verification(self) -> None:
        from duru.governance.ai_memory_trust import EXPECTED_RED, digest, red_rule
        self.assertEqual(len(EXPECTED_RED), 64)
        self.assertTrue(callable(digest) and callable(red_rule))

    def test_s57_ai_memory_canonical_integrity_check(self) -> None:
        from duru.governance.ai_memory_trust import validate
        with self.assertRaises(ValueError):
            validate("# Invalid protocol without red rule")

    def test_s58_ambiguous_ai_memory_authority_fail_closed(self) -> None:
        from duru.data.ai_memory_reader import AiMemorySourceError, AiMemoryV2Reader
        reader = AiMemoryV2Reader(self.root / "nonexistent_ai_memory")
        with self.assertRaises(AiMemorySourceError):
            reader.verify_integrity()

    def test_s59_composition_root_and_api_compatibility(self) -> None:
        from duru.core.protocols import get_factory
        self.assertIsNotNone(get_factory("trusted_approval_authority"))
        self.assertIsNotNone(get_factory("skill_registry"))
        self.assertIsNotNone(get_factory("skill_loader"))
        self.assertIsNotNone(get_factory("tool_permission_enforcer"))

    def test_s60_unauthorized_operation_zero_side_effects(self) -> None:
        auth = self._make_authority()
        reg = self._make_registry(auth)
        pkg_dir, manifest = _create_valid_skill_package(self.root / "pkgs")
        gate = SkillSecurityGate(audit_logger=self.audit, package_validator=SkillPackageValidator())
        assessment = gate.inspect_package(pkg_dir)
        reg.register_skill(manifest, assessment, package_dir=pkg_dir)
        rev_before = reg.revision
        with self.assertRaises(SkillApprovalError):
            reg.revoke_skill(manifest.skill_id, manifest.version, actor_id="attacker", reason="hack")
        self.assertEqual(reg.revision, rev_before)
        self.assertEqual(reg.get_by_id_version(manifest.skill_id, manifest.version).state, SkillQuarantineState.PENDING_APPROVAL)


if __name__ == "__main__":
    unittest.main()
