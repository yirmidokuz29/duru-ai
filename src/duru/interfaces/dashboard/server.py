"""Duru.ai yerel yönetim paneli HTTP sunucusu (`127.0.0.1`).

Amaç:
    Kullanıcının görevleri, sağlayıcı durumlarını, öncelik sırasını, görev devir
    geçmişini, ortak proje hafızasını ve denetim kayıtlarını yalnızca yerel
    bilgisayar (`127.0.0.1`) üzerinden Türkçe bir arayüzle yönetmesini sağlamak.

Güvenlik Kontrolleri:
    - Yalnızca loopback (`127.0.0.1`, `::1`, `localhost`) arayüzüne bağlanır.
    - `Host` ve `Origin`/`Referer` başlıklarıyla DNS rebinding engellenir.
    - Tüm `POST` işlemlerinde oturuma özel `X-Duru-CSRF` token zorunludur.
    - Katı `Content-Security-Policy`, `X-Frame-Options: DENY`, `nosniff`,
      `Cache-Control: no-store` başlıkları gönderilir.
    - Hiçbir uç noktada API anahtarları veya tokenlar açık metin döndürülmez.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from duru.core.config import update_provider_priorities
from duru.core.errors import (
    ConfigValidationError,
    DuplicateTaskExecutionError,
    DuruError,
    ProtectedPathError,
    WorkspaceBoundaryError,
)
from duru.core.paths import DuruPaths
from duru.core.models import (
    LIVE_RUNTIME_MODES,
    PermissionLevel,
    RuntimeMode,
    TaskEnvelope,
    TaskStatus,
    validate_permission,
    validate_runtime_mode,
)
from duru.execution.orchestrator import TaskOrchestrator
from duru.governance.redaction import redact_object, redact_text
from duru.interfaces.mcp.auth import is_loopback_host_header, is_loopback_origin
from duru.interfaces.mcp.server import collect_provider_statuses

_STATIC_DIR = DuruPaths.from_root().dashboard_resources_dir
_MAX_BODY_BYTES = 1_048_576
_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


class DashboardSecurityConfigError(DuruError):
    """Canlı runtime (staging/production) güvenlik gereksinimleri karşılanmadığında fırlatılır (fail-closed)."""


class DashboardServer:
    """Yalnızca `127.0.0.1` üzerinde çalışan yerel Türkçe Dashboard sunucusu."""

    def __init__(
        self,
        orchestrator: TaskOrchestrator,
        *,
        config_path: Path,
        host: str = "127.0.0.1",
        port: int = 8765,
        static_dir: Path | None = None,
        skill_registry: Any = None,
        approval_authority: Any = None,
        session_ttl_seconds: float = 900.0,
        pin_store_path: Path | None = None,
        runtime_mode: RuntimeMode | str = RuntimeMode.STAGING,
    ) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError(f"Dashboard yalnızca loopback bağlanabilir: {host!r}")
        self._runtime_mode = validate_runtime_mode(runtime_mode)
        self._orch = orchestrator
        self._config_path = config_path
        self._host = host
        self._requested_port = port
        self._static_dir = static_dir or _STATIC_DIR
        self._csrf_token = secrets.token_urlsafe(32)
        self._skill_registry = skill_registry
        self._approval_authority = approval_authority
        self._session_ttl_seconds = max(10.0, float(session_ttl_seconds))
        self._pin_store_path = pin_store_path.resolve() if pin_store_path is not None else None
        self._local_pin_hashes: dict[str, tuple[bytes, bytes]] = {}
        self._validate_live_security_config(require_pins_loaded=False)
        if self._pin_store_path is not None and self._pin_store_path.is_file():
            self._load_pin_store()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def runtime_mode(self) -> RuntimeMode:
        return self._runtime_mode

    def _validate_live_security_config(self, *, require_pins_loaded: bool) -> None:
        """Canlı modlarda (staging/production) kimlik doğrulama ve PIN deposunu fail-closed zorunlu kılar."""
        if self._runtime_mode not in LIVE_RUNTIME_MODES:
            return
        if self._approval_authority is None:
            self._orch.audit.log(
                "dashboard_startup_blocked",
                details={"runtime_mode": self._runtime_mode.value, "reason": "missing_approval_authority"},
            )
            raise DashboardSecurityConfigError(
                f"Canlı runtime ({self._runtime_mode.value}) modunda approval_authority zorunludur (fail-closed)."
            )
        required_methods = ("get_session", "create_session", "verify_domain_mac", "compute_domain_mac")
        if any(not callable(getattr(self._approval_authority, m, None)) for m in required_methods):
            self._orch.audit.log(
                "dashboard_startup_blocked",
                details={"runtime_mode": self._runtime_mode.value, "reason": "invalid_approval_authority"},
            )
            raise DashboardSecurityConfigError(
                f"Canlı runtime ({self._runtime_mode.value}) modunda geçersiz TrustedApprovalAuthority yapılandırması (fail-closed)."
            )
        if self._pin_store_path is None:
            self._orch.audit.log(
                "dashboard_startup_blocked",
                details={"runtime_mode": self._runtime_mode.value, "reason": "missing_pin_store_path"},
            )
            raise DashboardSecurityConfigError(
                f"Canlı runtime ({self._runtime_mode.value}) modunda pin_store_path zorunludur (fail-closed)."
            )
        if require_pins_loaded and (not self.is_auth_configured or not self._pin_store_path.is_file()):
            self._orch.audit.log(
                "dashboard_startup_blocked",
                details={"runtime_mode": self._runtime_mode.value, "reason": "pin_auth_not_configured"},
            )
            raise DashboardSecurityConfigError(
                f"Canlı runtime ({self._runtime_mode.value}) modunda PIN doğrulama altyapısı hazır değil; Dashboard başlatılamaz (fail-closed)."
            )

    @property
    def is_auth_configured(self) -> bool:
        """En az bir kullanıcı için kullanıcı tarafından belirlenmiş PIN yapılandırılmış mı?"""
        return bool(self._local_pin_hashes)

    def _load_pin_store(self) -> None:
        assert self._pin_store_path is not None
        raw = json.loads(self._pin_store_path.read_text(encoding="utf-8"))
        entries = raw.get("users", {})
        if self._approval_authority is not None:
            stored_mac = str(raw.get("store_mac", ""))
            body = {"schema_version": raw.get("schema_version"), "users": entries}
            if not self._approval_authority.verify_domain_mac("DURU_DASHBOARD_PIN_V1", body, stored_mac):
                raise ValueError("Dashboard PIN deposu HMAC doğrulaması başarısız (fail-closed)!")
        for uid, item in entries.items():
            salt = base64.b64decode(str(item["salt_b64"]), validate=True)
            digest = base64.b64decode(str(item["digest_b64"]), validate=True)
            self._local_pin_hashes[str(uid)] = (salt, digest)

    def _persist_pin_store(self) -> None:
        if self._pin_store_path is None:
            return
        users_dict = {
            uid: {
                "salt_b64": base64.b64encode(salt).decode("ascii"),
                "digest_b64": base64.b64encode(digest).decode("ascii"),
                "iterations": 100_000,
            }
            for uid, (salt, digest) in self._local_pin_hashes.items()
        }
        body = {"schema_version": "1.0", "users": users_dict}
        payload: dict[str, Any] = dict(body)
        if self._approval_authority is not None:
            payload["store_mac"] = self._approval_authority.compute_domain_mac("DURU_DASHBOARD_PIN_V1", body)
        self._pin_store_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._pin_store_path.with_suffix(self._pin_store_path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._pin_store_path)

    def configure_local_pin(self, user_id: str, pin: str) -> None:
        """Kullanıcı tarafından belirlenen yerel PIN/parolayı PBKDF2-HMAC-SHA256 ile kalıcı saklar."""
        if not user_id.strip() or len(pin) < 6:
            raise ValueError("Kullanıcı kimliği boş olamaz ve PIN en az 6 karakter olmalıdır.")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 100_000)
        self._local_pin_hashes[user_id.strip()] = (salt, digest)
        self._persist_pin_store()

    def _verify_local_pin(self, user_id: str, pin: str) -> bool:
        stored = self._local_pin_hashes.get(user_id.strip())
        if stored is None or not pin:
            return False
        salt, expected = stored
        actual = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 100_000)
        return hmac.compare_digest(expected, actual)

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    @property
    def csrf_token(self) -> str:
        return self._csrf_token

    def start(self) -> None:
        if self._httpd is not None:
            return
        self._validate_live_security_config(require_pins_loaded=True)
        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                _ = (format, args)

            def _apply_security_headers(self) -> None:
                self.send_header("Content-Security-Policy", _CSP_HEADER)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")

            def _send_json(
                self,
                status_code: int,
                payload: dict[str, Any],
                *,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                raw = json.dumps(redact_object(payload), ensure_ascii=False).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self._apply_security_headers()
                self.end_headers()
                self.wfile.write(raw)

            def _get_authenticated_session(self) -> Any | None:
                if server_ref._approval_authority is None:
                    return None
                raw_cookie = self.headers.get("Cookie", "")
                if not raw_cookie:
                    return None
                jar = SimpleCookie()
                try:
                    jar.load(raw_cookie)
                except Exception:
                    return None
                morsel = jar.get("duru_session")
                if morsel is None or not morsel.value:
                    return None
                return server_ref._approval_authority.get_session(morsel.value)

            def _send_static(self, filename: str, content_type: str) -> None:
                file_path = (server_ref._static_dir / filename).resolve()
                if server_ref._static_dir.resolve() not in file_path.parents or not file_path.is_file():
                    self._send_json(404, {"error": "Statik dosya bulunamadı."})
                    return
                raw = file_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self._apply_security_headers()
                self.end_headers()
                self.wfile.write(raw)

            def _check_loopback(self) -> bool:
                if not is_loopback_host_header(self.headers.get("Host")):
                    server_ref._orch.audit.log(
                        "dashboard_rebinding_blocked",
                        details={"host": self.headers.get("Host")},
                    )
                    self._send_json(403, {"error": "Yalnızca yerel loopback Host kabul edilir."})
                    return False
                origin = self.headers.get("Origin") or self.headers.get("Referer")
                if not is_loopback_origin(origin):
                    server_ref._orch.audit.log(
                        "dashboard_origin_blocked",
                        details={"origin": origin},
                    )
                    self._send_json(403, {"error": "Harici Origin/Referer reddedildi."})
                    return False
                return True

            def _check_csrf(self) -> bool:
                provided = self.headers.get("X-Duru-CSRF", "").strip()
                if not provided or not hmac.compare_digest(provided, server_ref._csrf_token):
                    server_ref._orch.audit.log("dashboard_csrf_rejected", details={"path": self.path})
                    self._send_json(403, {"error": "Geçersiz veya eksik CSRF tokenı."})
                    return False
                return True

            def _read_json_body(self) -> dict[str, Any] | None:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    self._send_json(400, {"error": "Geçersiz Content-Length."})
                    return None
                if length <= 0 or length > _MAX_BODY_BYTES:
                    self._send_json(413, {"error": "İstek gövdesi boyutu sınır dışında."})
                    return None
                raw = self.rfile.read(length)
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "Geçersiz JSON gövdesi."})
                    return None
                if not isinstance(parsed, dict):
                    self._send_json(400, {"error": "JSON nesnesi bekleniyor."})
                    return None
                return parsed

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_loopback():
                    return
                path = self.path.split("?", 1)[0]

                if path == "/" or path == "/index.html":
                    self._send_static("index.html", "text/html; charset=utf-8")
                    return
                if path == "/styles.css":
                    self._send_static("styles.css", "text/css; charset=utf-8")
                    return
                if path == "/app.js":
                    self._send_static("app.js", "application/javascript; charset=utf-8")
                    return
                if path == "/api/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "service": "duru-dashboard",
                            "host": server_ref._host,
                            "port": server_ref.port,
                            "csrf_token": server_ref._csrf_token,
                        },
                    )
                    return
                if path == "/api/overview":
                    self._send_json(200, server_ref._build_overview())
                    return
                if path == "/api/tasks":
                    self._send_json(
                        200,
                        {"tasks": server_ref._orch.task_store.list_tasks(limit=200)},
                    )
                    return
                if path == "/api/task-plans":
                    plans = server_ref._orch.plans
                    entries = [plans.overview(task_id) for task_id in server_ref._orch.task_store.recent_plan_ids()]
                    self._send_json(200, {"plans": entries})
                    return
                if path.startswith("/api/tasks/") and path.endswith("/result"):
                    task_id = unquote(path[len("/api/tasks/") : -len("/result")].strip("/"))
                    self._send_json(
                        200,
                        {
                            "task_id": task_id,
                            "report": server_ref._orch.task_store.get_report(task_id),
                        },
                    )
                    return
                if path.startswith("/api/tasks/") and path.endswith("/handoffs"):
                    task_id = unquote(path[len("/api/tasks/") : -len("/handoffs")].strip("/"))
                    self._send_json(
                        200,
                        {
                            "task_id": task_id,
                            "handoffs": server_ref._orch.task_store.get_handoff_history(task_id),
                        },
                    )
                    return
                if path == "/api/providers":
                    self._send_json(200, {"providers": collect_provider_statuses(server_ref._orch)})
                    return
                if path == "/api/memory":
                    self._send_json(200, {"memory": server_ref._read_memory_snapshot()})
                    return
                if path == "/api/audit":
                    events = server_ref._orch.audit.read_events()[-100:]
                    self._send_json(200, {"events": list(reversed(events))})
                    return
                if path == "/api/settings":
                    self._send_json(200, {"settings": server_ref._safe_settings_view()})
                    return
                if path == "/api/skills/approval-requests":
                    sess = self._get_authenticated_session()
                    if sess is None:
                        self._send_json(401, {"ok": False, "error": "Kimlik doğrulamalı kullanıcı oturumu zorunludur."})
                        return
                    if server_ref._approval_authority is None or server_ref._skill_registry is None:
                        self._send_json(503, {"ok": False, "error": "Skill onay otoritesi yapılandırılmamış."})
                        return
                    reqs = []
                    for r in server_ref._approval_authority.list_pending_requests():
                        entry = server_ref._skill_registry.get_by_id_version(r.skill_id, r.version)
                        reqs.append(
                            {
                                "request_id": r.request_id,
                                "skill_id": r.skill_id,
                                "version": r.version,
                                "source": entry.source if entry else "unknown",
                                "license": entry.license if entry else "unknown",
                                "package_sha256": r.package_sha256,
                                "security_assessment_ref": r.assessment_audit_ref,
                                "policy_version": r.policy_version,
                                "requested_permissions": [p.value for p in r.requested_permissions],
                                "requested_tools": list(r.requested_tools),
                                "workspace_key": r.workspace_key,
                                "project_id": r.project_id,
                                "expires_at_epoch": r.expires_at_epoch,
                            }
                        )
                    self._send_json(200, {"ok": True, "user_id": sess.user_id, "requests": reqs})
                    return

                self._send_json(404, {"error": "Uç nokta bulunamadı."})

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_loopback() or not self._check_csrf():
                    return
                path = self.path.split("?", 1)[0]

                if path == "/api/tasks":
                    body = self._read_json_body()
                    if body is None:
                        return
                    try:
                        envelope = TaskEnvelope.from_dict(
                            {
                                "title": body.get("title") or str(body.get("goal", ""))[:60],
                                "goal": body.get("goal", ""),
                                "workspace_path": body.get("workspace_path", ""),
                                "acceptance_criteria": body.get("acceptance_criteria") or [],
                                "planned_steps": body.get("planned_steps") or [],
                                "dedupe_key": body.get("dedupe_key"),
                                "allow_paid": False,
                                "metadata": {"source": "dashboard"},
                            }
                        )
                        task_id = server_ref._orch.submit_task(
                            envelope, enforce_approval_check=True, plan=body.get("plan")
                        )
                        row = server_ref._orch.task_store.get_task_row(task_id) or {}
                        needs_approval = row.get("status") == TaskStatus.NEEDS_APPROVAL
                        approval_reason = server_ref._orch.task_store.task_approval_reason(task_id)
                        self._send_json(
                            201,
                            {
                                "ok": True,
                                "task_id": task_id,
                                "status": row.get("status", TaskStatus.QUEUED.value),
                                "needs_approval": needs_approval,
                                "approval_reason": approval_reason,
                            },
                        )
                    except (
                        ValueError,
                        DuplicateTaskExecutionError,
                        ProtectedPathError,
                        WorkspaceBoundaryError,
                    ) as exc:
                        self._send_json(400, {"ok": False, "error": redact_text(str(exc))})
                    return

                if path.startswith("/api/tasks/") and path.endswith("/cancel"):
                    task_id = unquote(path[len("/api/tasks/") : -len("/cancel")].strip("/"))
                    body = self._read_json_body() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                    if body is None:
                        return
                    reason = str(body.get("reason") or "Dashboard üzerinden iptal edildi.")
                    ok = server_ref._orch.cancel_task(task_id, reason=reason)
                    if not ok:
                        self._send_json(400, {"ok": False, "error": "Görev iptal edilemedi."})
                        return
                    self._send_json(200, {"ok": True, "task_id": task_id, "status": TaskStatus.CANCELLED.value})
                    return

                if path.startswith("/api/tasks/") and path.endswith("/approve"):
                    task_id = unquote(path[len("/api/tasks/") : -len("/approve")].strip("/"))
                    if server_ref._approval_authority is not None:
                        sess = self._get_authenticated_session()
                        if sess is None:
                            clen = int(self.headers.get("Content-Length") or "0")
                            if 0 < clen <= 4096:
                                self.rfile.read(clen)
                            server_ref._orch.audit.log(
                                "dashboard_task_approval_denied",
                                task_id=task_id,
                                details={"reason": "unauthenticated_session"},
                            )
                            self._send_json(
                                401,
                                {"ok": False, "error": "Görev onayı için kimlik doğrulamalı kullanıcı oturumu zorunludur."},
                            )
                            return
                        body = self._read_json_body() if int(self.headers.get("Content-Length") or "0") > 0 else {}
                        if body is None:
                            return
                        exp_tid = body.get("expected_task_id")
                        if exp_tid is not None and str(exp_tid).strip() != task_id:
                            server_ref._orch.audit.log(
                                "dashboard_task_approval_denied",
                                task_id=task_id,
                                details={"reason": "task_id_mismatch", "expected_task_id": str(exp_tid)},
                            )
                            self._send_json(
                                409,
                                {"ok": False, "error": "Onaylanan task_id hedef görevle uyuşmuyor."},
                            )
                            return
                        if server_ref._orch.task_store.get_task_row(task_id) is None:
                            self._send_json(404, {"ok": False, "error": "Görev bulunamadı."})
                            return
                        raw_perms = body.get("approved_permissions")
                        if raw_perms is None:
                            parsed_perms = frozenset({PermissionLevel.READ_ONLY})
                        elif isinstance(raw_perms, list):
                            try:
                                parsed_perms = frozenset(validate_permission(p) for p in raw_perms)
                            except ValueError as exc:
                                self._send_json(400, {"ok": False, "error": redact_text(str(exc))})
                                return
                        else:
                            self._send_json(400, {"ok": False, "error": "'approved_permissions' listesi geçersiz."})
                            return

                        if PermissionLevel.WORKSPACE_WRITE in parsed_perms and body.get("confirm_workspace_write") is not True:
                            server_ref._orch.audit.log(
                                "dashboard_task_approval_denied",
                                task_id=task_id,
                                details={"reason": "missing_explicit_write_confirmation", "actor_id": sess.user_id},
                            )
                            self._send_json(
                                400,
                                {
                                    "ok": False,
                                    "error": "WORKSPACE_WRITE için açık kullanıcı onayı (confirm_workspace_write=true) zorunludur.",
                                },
                            )
                            return

                        approval_ref = f"dash-task-appr-{sess.session_id[:12]}-{task_id}"
                        ok, bounded_perms = server_ref._orch.approve_task_with_scope(
                            task_id,
                            granted_permissions=parsed_perms,
                            actor_id=sess.user_id,
                            approval_ref=approval_ref,
                        )
                        if not ok:
                            self._send_json(400, {"ok": False, "error": "Görev onaylanamadı."})
                            return
                        updated_row = server_ref._orch.task_store.get_task_row(task_id) or {}
                        actual_status = str(updated_row.get("status") or TaskStatus.QUEUED.value)
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "task_id": task_id,
                                "status": actual_status,
                                "actor_id": sess.user_id,
                                "approval_ref": approval_ref,
                                "granted_permissions": sorted(p.value for p in bounded_perms),
                            },
                        )
                        return

                    # Geriye dönük izole birim test yolu (approval_authority=None; örtük WORKSPACE_WRITE vermez)
                    ok = server_ref._orch.approve_task(task_id)
                    if not ok:
                        self._send_json(400, {"ok": False, "error": "Görev onaylanamadı."})
                        return
                    updated_row = server_ref._orch.task_store.get_task_row(task_id) or {}
                    actual_status = str(updated_row.get("status") or TaskStatus.QUEUED.value)
                    self._send_json(200, {"ok": True, "task_id": task_id, "status": actual_status})
                    return

                if path.startswith("/api/providers/") and path.endswith("/recheck"):
                    pid = unquote(path[len("/api/providers/") : -len("/recheck")].strip("/"))
                    from duru.core.config import EXCLUDED_CHAIN_PROVIDER_IDS, REMOVED_PROVIDER_IDS

                    if pid in REMOVED_PROVIDER_IDS or pid in EXCLUDED_CHAIN_PROVIDER_IDS:
                        self._send_json(
                            404,
                            {"ok": False, "error": "Sağlayıcı görev zincirinde yer almıyor."},
                        )
                        return
                    entry = server_ref._orch.config.get_provider(pid)
                    adapter = server_ref._orch.registry.get(pid)
                    if entry is None or adapter is None:
                        self._send_json(404, {"ok": False, "error": "Sağlayıcı bulunamadı."})
                        return
                    if not entry.enabled or not entry.tos_verified:
                        self._send_json(
                            403,
                            {"ok": False, "error": "Pasif veya devre dışı sağlayıcı kontrol edilemez."},
                        )
                        return
                    healthy = bool(adapter.health_check())
                    if healthy:
                        server_ref._orch.circuit_breaker.reset_provider(pid)
                        server_ref._orch.audit.log(
                            "provider_auth_recovered",
                            provider_id=pid,
                            details={"trigger": "dashboard_recheck"},
                        )
                    else:
                        server_ref._orch.audit.log(
                            "provider_health_recheck_failed",
                            provider_id=pid,
                        )
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "provider_id": pid,
                            "healthy": healthy,
                            "providers": collect_provider_statuses(server_ref._orch),
                        },
                    )
                    return

                if path == "/api/providers/priority":
                    body = self._read_json_body()
                    if body is None:
                        return
                    # Pasif / doğrulanmamış / ücretli sağlayıcıyı etkinleştirme denemesini açıkça reddet
                    if any(k in body for k in ("enable", "enabled", "tos_verified", "allow_paid", "manual_only")):
                        server_ref._orch.audit.log(
                            "dashboard_policy_violation",
                            details={"reason": "Panelden pasif/ücretli sağlayıcı etkinleştirme reddedildi"},
                        )
                        self._send_json(
                            403,
                            {
                                "ok": False,
                                "error": "Doğrulanmamış, ücretli veya pasif sağlayıcılar panelden etkinleştirilemez.",
                            },
                        )
                        return
                    order = body.get("ordered_ids")
                    if not isinstance(order, list):
                        self._send_json(400, {"ok": False, "error": "'ordered_ids' listesi zorunludur."})
                        return
                    try:
                        updated_cfg = update_provider_priorities(
                            server_ref._config_path, [str(x) for x in order]
                        )
                        server_ref._orch.config = updated_cfg
                        server_ref._orch.audit.log(
                            "provider_priority_updated",
                            details={"ordered_ids": [p.id for p in updated_cfg.ordered_providers()]},
                        )
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "providers": collect_provider_statuses(server_ref._orch),
                            },
                        )
                    except ConfigValidationError as exc:
                        self._send_json(400, {"ok": False, "error": redact_text(str(exc))})
                    return

                if path == "/api/auth/login":
                    body = self._read_json_body()
                    if body is None:
                        return
                    if server_ref._approval_authority is None:
                        self._send_json(503, {"ok": False, "error": "Onay otoritesi yapılandırılmamış."})
                        return
                    user_id = str(body.get("user_id", "")).strip()
                    pin = str(body.get("pin", ""))
                    if not server_ref._verify_local_pin(user_id, pin):
                        server_ref._orch.audit.log("dashboard_auth_failed", details={"user_id": user_id})
                        self._send_json(401, {"ok": False, "error": "Geçersiz kullanıcı kimliği veya PIN."})
                        return
                    try:
                        # Çağrı kaynağı daima sunucu tarafından belirlenir ("local_dashboard")
                        sess = server_ref._approval_authority.create_session(
                            user_id,
                            origin="local_dashboard",
                            ttl_seconds=server_ref._session_ttl_seconds,
                        )
                    except Exception as exc:
                        self._send_json(403, {"ok": False, "error": redact_text(str(exc))})
                        return
                    cookie_val = f"duru_session={sess.session_id}; HttpOnly; SameSite=Strict; Path=/"
                    self._send_json(
                        200,
                        {"ok": True, "user_id": sess.user_id, "expires_at_epoch": sess.expires_at_epoch},
                        extra_headers={"Set-Cookie": cookie_val},
                    )
                    return

                if path == "/api/auth/logout":
                    sess = self._get_authenticated_session()
                    if sess is not None and server_ref._approval_authority is not None:
                        server_ref._approval_authority.invalidate_session(sess.session_id)
                    self._send_json(
                        200,
                        {"ok": True},
                        extra_headers={"Set-Cookie": "duru_session=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/"},
                    )
                    return

                if path == "/api/skills/approve":
                    sess = self._get_authenticated_session()
                    if sess is None:
                        clen = int(self.headers.get("Content-Length") or "0")
                        if 0 < clen <= 4096:
                            self.rfile.read(clen)
                        self._send_json(401, {"ok": False, "error": "Kimlik doğrulamalı kullanıcı oturumu zorunludur."})
                        return
                    if server_ref._approval_authority is None or server_ref._skill_registry is None:
                        self._send_json(503, {"ok": False, "error": "Skill onay otoritesi yapılandırılmamış."})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    req_id = str(body.get("request_id", "")).strip()
                    req = server_ref._approval_authority.get_request(req_id)
                    if req is None:
                        self._send_json(404, {"ok": False, "error": "Onay talebi bulunamadı."})
                        return
                    exp_sha = str(body.get("expected_package_sha256", "")).strip().lower()
                    exp_ver = str(body.get("expected_version", "")).strip()
                    if not exp_sha or not exp_ver:
                        self._send_json(
                            400,
                            {"ok": False, "error": "expected_package_sha256 ve expected_version alanları zorunludur."},
                        )
                        return
                    if exp_sha != req.package_sha256.lower():
                        self._send_json(409, {"ok": False, "error": "Gösterilen paket hash değeri talep kaydıyla uyuşmuyor."})
                        return
                    if exp_ver != req.version:
                        self._send_json(409, {"ok": False, "error": "Gösterilen sürüm talep kaydıyla uyuşmuyor."})
                        return
                    if "expected_permissions" in body:
                        exp_perms = sorted(str(p) for p in (body.get("expected_permissions") or []))
                        req_perms = sorted(p.value for p in req.requested_permissions)
                        if exp_perms != req_perms:
                            self._send_json(409, {"ok": False, "error": "Onaylanan izin kapsamı sunulan taleple uyuşmuyor."})
                            return
                    if "expected_tools" in body:
                        exp_tools = sorted(str(t) for t in (body.get("expected_tools") or []))
                        req_tools = sorted(req.requested_tools)
                        if exp_tools != req_tools:
                            self._send_json(409, {"ok": False, "error": "Onaylanan araç kapsamı sunulan taleple uyuşmuyor."})
                            return
                    if "expected_workspace_key" in body:
                        if str(body.get("expected_workspace_key", "")).strip() != req.workspace_key:
                            self._send_json(409, {"ok": False, "error": "Onaylanan workspace kapsamı sunulan taleple uyuşmuyor."})
                            return
                    try:
                        # Oturum origin'i sunucu tarafında "local_dashboard" olarak sabitlenmiştir
                        sealed = server_ref._approval_authority.issue_approval(
                            req_id,
                            sess,
                            csrf_token=sess.csrf_token,
                        )
                        approved = server_ref._skill_registry.approve_skill_with_sealed_record(
                            req.skill_id,
                            req.version,
                            sealed,
                            expected_workspace_key=req.workspace_key,
                            set_active=bool(body.get("set_active", False)),
                        )
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "approval_id": sealed.approval_id,
                                "skill_id": approved.skill_id,
                                "version": approved.version,
                                "state": approved.state.value,
                            },
                        )
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": redact_text(str(exc))})
                    return

                if path == "/api/skills/revoke":
                    sess = self._get_authenticated_session()
                    if sess is None:
                        self._send_json(401, {"ok": False, "error": "Kimlik doğrulamalı kullanıcı oturumu zorunludur."})
                        return
                    if server_ref._approval_authority is None or server_ref._skill_registry is None:
                        self._send_json(503, {"ok": False, "error": "Skill onay otoritesi yapılandırılmamış."})
                        return
                    body = self._read_json_body()
                    if body is None:
                        return
                    skill_id = str(body.get("skill_id", "")).strip()
                    version = str(body.get("version", "")).strip()
                    reason = str(body.get("reason", "Dashboard üzerinden iptal edildi.")).strip()
                    try:
                        entry = server_ref._skill_registry.get_by_id_version(skill_id, version)
                        if entry and entry.approval_record:
                            server_ref._approval_authority.revoke_approval(entry.approval_record.approval_id)
                        revoked = server_ref._skill_registry.revoke_skill(
                            skill_id, version, actor_id=sess.user_id, reason=reason
                        )
                        self._send_json(
                            200,
                            {"ok": True, "skill_id": revoked.skill_id, "version": revoked.version, "state": revoked.state.value},
                        )
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": redact_text(str(exc))})
                    return

                self._send_json(404, {"error": "Uç nokta bulunamadı."})

        self._httpd = ThreadingHTTPServer((self._host, self._requested_port), _Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="duru-dashboard-http", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def _read_memory_snapshot(self) -> dict[str, Any]:
        snap_path = self._orch.paths.project_memory_json_path
        if not snap_path.is_file():
            return {}
        return dict(redact_object(json.loads(snap_path.read_text(encoding="utf-8"))))

    def _safe_settings_view(self) -> dict[str, Any]:
        cfg = self._orch.config
        nv = cfg.get_provider("nvidia_nim")
        return {
            "dashboard_host": cfg.dashboard_host,
            "dashboard_port": self.port,
            "mcp_host": cfg.mcp_host,
            "mcp_port": cfg.mcp_port,
            "allow_paid": cfg.allow_paid,
            "auth_error_policy": cfg.auth_error_policy,
            "max_total_attempts_per_task": cfg.max_total_attempts_per_task,
            "max_handoffs_per_task": cfg.max_handoffs_per_task,
            "lease_ttl_seconds": cfg.lease_ttl_seconds,
            "protected_paths": list(cfg.protected_paths),
            "nvidia_model": nv.model if nv else None,
            "nvidia_fallback_models": list(nv.fallback_models) if nv else [],
            "nvidia_timeout_seconds": nv.timeout_seconds if nv else None,
            "nvidia_max_retries": nv.max_retries if nv else None,
            "nvidia_http_max_retries": nv.http_max_retries if nv else None,
            "nvidia_max_tool_rounds": nv.max_tool_rounds if nv else None,
            "nvidia_max_tokens": nv.max_tokens if nv else None,
        }

    def _build_overview(self) -> dict[str, Any]:
        tasks = self._orch.task_store.list_tasks(limit=200)
        pending_statuses = {
            TaskStatus.PENDING.value,
            TaskStatus.NEEDS_APPROVAL.value,
            TaskStatus.QUEUED.value,
            TaskStatus.RECOVERED_QUEUED.value,
        }
        active_statuses = {TaskStatus.RUNNING.value, TaskStatus.PAUSED_HANDOFF.value}
        pending = [t for t in tasks if t["status"] in pending_statuses]
        active = [t for t in tasks if t["status"] in active_statuses]
        finished = [t for t in tasks if t["status"] not in pending_statuses and t["status"] not in active_statuses]

        # Son görevlerin handoff özetlerini topla
        handoffs: list[dict[str, Any]] = []
        for t in tasks[:25]:
            for item in self._orch.task_store.get_handoff_history(str(t["task_id"])):
                handoffs.append(item)

        return {
            "summary": {
                "total": len(tasks),
                "pending": len(pending),
                "active": len(active),
                "finished": len(finished),
                "system_status": "Çalışıyor (127.0.0.1)",
            },
            "pending_tasks": pending,
            "active_tasks": active,
            "finished_tasks": finished,
            "providers": collect_provider_statuses(self._orch),
            "handoffs": handoffs[-30:],
            "memory": self._read_memory_snapshot(),
            "audit_events": list(reversed(self._orch.audit.read_events()[-50:])),
            "settings": self._safe_settings_view(),
        }
