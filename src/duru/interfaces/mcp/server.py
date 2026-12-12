"""Duru.ai Modüler MCP Sunucusu (`stdio` ve `127.0.0.1` HTTP JSON-RPC 2.0).

Amaç:
    ChatGPT Desktop yerel MCP eklentisi veya ileride kullanıcı onaylı Secure MCP
    Tunnel üzerinden Duru.ai'ye yalnızca 8 izin listeli görev yönetimi aracını
    açmak; doğrudan sınırsız terminal veya tüm bilgisayar dosya erişimi
    vermemek.

Çalışma Biçimi:
    - JSON-RPC 2.0 mesajlarını (`initialize`, `notifications/initialized`,
      `ping`, `tools/list`, `tools/call`) işler.
    - Her araç çağrısı `TaskOrchestrator`, `TaskEnvelope`, `ProtectedPathError`,
      `WorkspaceBoundaryError`, `classify_approval_requirement` ve `AuditLogger`
      mekanizmalarından geçer.
"""

from __future__ import annotations

import json
import math
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from duru.core.errors import (
    ConfigValidationError,
    ErrorCategory,
    DuplicateTaskExecutionError,
    ProtectedPathError,
    WorkspaceBoundaryError,
)
from duru.core.models import TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.governance.redaction import redact_object, redact_text
from duru.providers.antigravity_cli import resolve_agy_binary

from duru.interfaces.mcp.auth import McpAuthManager, is_loopback_host_header, is_loopback_origin

MCP_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
_MAX_HTTP_BODY_BYTES = 1_048_576  # 1 MiB

MCP_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "submit_task",
        "description": (
            "Duru.ai görev kuyruğuna yeni görev ekler. Korunan yollara erişimi engeller ve "
            "yüksek riskli/ücretli görevleri kullanıcı onayı (`NEEDS_APPROVAL`) durumuna alır."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Kısa görev başlığı"},
                "goal": {"type": "string", "description": "Görevin açık tanımı ve hedefi"},
                "workspace_path": {"type": "string", "description": "İzin verilen hedef çalışma alanı dizini"},
                "acceptance_criteria": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Kabul kriterleri listesi",
                },
                "planned_steps": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Planlanan adımlar",
                },
                "dedupe_key": {"type": "string", "description": "Çift gönderimi engelleyen tekil anahtar"},
                "plan": {
                    "type": "array", "minItems": 1, "maxItems": 100,
                    "items": {
                        "type": "object",
                        "required": ["key", "goal", "acceptance_criteria", "artifacts"],
                        "properties": {
                            "key": {"type": "string"}, "title": {"type": "string"}, "goal": {"type": "string"},
                            "depends_on": {"type": "array", "items": {"type": "string"}},
                            "acceptance_criteria": {"type": "array", "items": {"type": "string"}},
                            "checks": {"type": "array", "items": {"type": "string"}},
                            "artifacts": {"type": "object", "additionalProperties": {"type": "string"}},
                        },
                    },
                },
            },
            "required": ["goal", "workspace_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_task_status",
        "description": "Belirtilen görev kimliğinin güncel durumunu ve ilerleme bilgisini getirir.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_tasks",
        "description": "Duru.ai görev kuyruğundaki görevleri (isteğe bağlı durum filtresiyle) listeler.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_task_result",
        "description": "Tamamlanmış, durdurulmuş veya iptal edilmiş bir görevin sonuç raporunu getirir.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cancel_task",
        "description": "Henüz tamamlanmamış bir görevi güvenli şekilde durdurur ve çalışma alanı kilidini bırakır.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_provider_status",
        "description": "Sağlayıcı öncelik sırası, sağlık/cooldown durumu ve kullanılabilirlik özetini getirir (sır içermez).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_system_status",
        "description": "Duru.ai çekirdek sistem sağlığını, kuyruk sayılarını ve güvenlik ayarlarını getirir.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_handoff_history",
        "description": "Bir görevin sağlayıcılar arası `HandoffPacket` devir geçmişini getirir.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
            "additionalProperties": False,
        },
    },
]

_ALLOWED_TOOL_NAMES = frozenset(schema["name"] for schema in MCP_TOOL_SCHEMAS)


def collect_provider_statuses(orchestrator: TaskOrchestrator) -> list[dict[str, Any]]:
    """Tüm sağlayıcıların teknik sağlık (`health_status`) ve görev hazırlık (`readiness`) durumunu ayrı ayrı derler."""
    states = orchestrator.task_store.list_all_provider_states()
    now = orchestrator.clock()
    output: list[dict[str, Any]] = []

    for entry in orchestrator.config.ordered_providers():
        db_state = states.get(entry.id, {})
        cooldown_until = db_state.get("cooldown_until")
        remaining_cooldown = (
            max(0, math.ceil(float(cooldown_until) - now)) if cooldown_until is not None else 0
        )
        circuit_status = db_state.get("status")
        last_err_cat = db_state.get("last_error_category")

        quota_status = "Bilinmiyor (doğrulanabilir canlı kota API'si yok)"
        missing_setup = ""

        # 1) Pasif politika / devre dışı kontrolü
        is_policy_disabled = (
            (not entry.enabled)
            or (not entry.tos_verified)
            or (entry.cost_tier == "paid_api" and not orchestrator.config.allow_paid)
        )
        if is_policy_disabled:
            health_status = "PASSIVE"
            health_detail = (
                "Kullanım koşulları doğrulaması yapılmadığı için pasif."
                if not entry.tos_verified
                else "Ücretli API politikası kapalı."
                if (entry.cost_tier == "paid_api" and not orchestrator.config.allow_paid)
                else "Yapılandırmada devre dışı."
            )
            readiness = "pasif"
            readiness_detail = "Otomatik görev yönlendirmesine kapalı."
            quota_status = "Pasif"
        else:
            # 2) Yerel önkoşul kontrolü (CLI ikilisi / API anahtarı / adaptör varlığı)
            if orchestrator.registry.get(entry.id) is None:
                missing_setup = "Sağlayıcı adaptörü henüz kayıtlı değil."
            elif entry.id == "antigravity_g082" and not resolve_agy_binary():
                missing_setup = "agy CLI bulunamadı."
            elif entry.id == "nvidia_nim":
                key_env = entry.api_key_env or "NVIDIA_NIM_API_KEY"
                has_key = bool(os.environ.get(key_env, "").strip())
                if has_key:
                    quota_status = f"Yerel üst sınır: {entry.rpm_limit or 30} RPM (gerçek bakiye bilinmiyor)"
                else:
                    missing_setup = f"{key_env} ortam değişkeni tanımlı değil."
                    quota_status = "Kullanılamıyor (anahtar yok)"
            elif entry.id == "ollama_local":
                quota_status = "Yerel çalışma zamanı (ücretsiz / çevrimdışı)"

            if missing_setup:
                health_status = "UNCONFIGURED"
                health_detail = missing_setup
                readiness = "kullanilamiyor"
                readiness_detail = f"Kullanılamıyor ({missing_setup})"
            else:
                # 3) Teknik sağlık durumu (altyapı / kimlik / hata geçmişi)
                if circuit_status == "AUTH_BLOCKED":
                    health_status = "UNHEALTHY"
                    health_detail = "Kimlik doğrulama engeli etkin (oturum veya API anahtarı yenilenmeli)."
                elif last_err_cat == ErrorCategory.PAYMENT_REQUIRED.value and remaining_cooldown > 0:
                    health_status = "UNHEALTHY"
                    health_detail = "Son istek ücretli katman engeline (HTTP 402) takıldı."
                elif circuit_status == "COOLDOWN" and remaining_cooldown > 0:
                    if last_err_cat == ErrorCategory.QUOTA_ERROR.value:
                        health_status = "HEALTHY"
                        health_detail = "Altyapı sağlıklı; geçici kota/hız sınırı beklemesinde."
                    else:
                        health_status = "DEGRADED"
                        health_detail = f"Geçici sağlayıcı hatası ({last_err_cat or 'COOLDOWN'})."
                else:
                    health_status = "HEALTHY"
                    health_detail = "Teknik önkoşullar mevcut; etkin hata kaydı yok."

                # 4) Görev almaya hazır olma durumu (kuyruk uygunluğu + cooldown + manuel kilit)
                if entry.manual_only:
                    readiness = "pasif"
                    readiness_detail = "Yalnızca manuel modda (otomatik kuyruk görevi almaz)."
                elif health_status == "UNHEALTHY":
                    readiness = "kullanilamiyor"
                    readiness_detail = health_detail
                elif circuit_status == "COOLDOWN" and remaining_cooldown > 0:
                    readiness = "beklemede"
                    readiness_detail = f"Beklemede ({remaining_cooldown} sn cooldown kaldı)."
                else:
                    readiness = "hazir"
                    readiness_detail = (
                        f"Görev almaya hazır ({entry.model})"
                        if entry.model
                        else "Görev almaya hazır."
                    )

        output.append(
            {
                "id": entry.id,
                "display_name": entry.display_name,
                "priority": entry.priority,
                "enabled": entry.enabled,
                "manual_only": entry.manual_only,
                "tos_verified": entry.tos_verified,
                "cost_tier": entry.cost_tier,
                "readiness": readiness,
                "readiness_detail": readiness_detail,
                "can_accept_tasks": readiness == "hazir",
                "health_status": health_status,
                "health_detail": health_detail,
                "cooldown_remaining_seconds": remaining_cooldown,
                "quota_status": quota_status,
                "rpm_limit": entry.rpm_limit,
                "model": entry.model,
                "fallback_models": list(entry.fallback_models),
                "timeout_seconds": entry.timeout_seconds,
                "max_retries": entry.max_retries,
                "http_max_retries": entry.http_max_retries,
                "max_tool_rounds": entry.max_tool_rounds,
                "max_tokens": entry.max_tokens,
                "last_error_category": last_err_cat,
                "last_error_message": db_state.get("last_error_message"),
            }
        )
    return output


class DuruMcpServer:
    """JSON-RPC 2.0 tabanlı modüler MCP araç sunucusu."""

    def __init__(
        self,
        orchestrator: TaskOrchestrator,
        *,
        auth_manager: McpAuthManager | None = None,
    ) -> None:
        self._orch = orchestrator
        self._auth = auth_manager or McpAuthManager(
            orchestrator.paths.memory_dir / "mcp_client_token.txt"
        )

    @property
    def auth_manager(self) -> McpAuthManager:
        return self._auth

    def handle_json_rpc(
        self,
        payload: dict[str, Any],
        *,
        client_label: str = "stdio",
    ) -> dict[str, Any] | None:
        """Tek bir JSON-RPC 2.0 MCP isteğini işler ve yanıt sözlüğü döner."""
        req_id = payload.get("id")
        method = str(payload.get("method") or "")
        params = payload.get("params") or {}

        if req_id is None and method.startswith("notifications/"):
            return None

        if method == "initialize":
            requested_version = (
                str(params.get("protocolVersion") or "").strip()
                if isinstance(params, dict)
                else ""
            )
            negotiated_version = (
                requested_version
                if requested_version in SUPPORTED_PROTOCOL_VERSIONS
                else MCP_PROTOCOL_VERSION
            )
            return self._ok(
                req_id,
                {
                    "protocolVersion": negotiated_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "duru-ai-mcp", "version": "0.4.1"},
                },
            )

        if method == "ping":
            return self._ok(req_id, {})

        if method == "resources/list":
            return self._ok(req_id, {"resources": []})

        if method == "prompts/list":
            return self._ok(req_id, {"prompts": []})

        if method == "tools/list":
            return self._ok(req_id, {"tools": MCP_TOOL_SCHEMAS})

        if method == "tools/call":
            if not isinstance(params, dict):
                return self._error(req_id, -32602, "Geçersiz tools/call parametreleri.")
            tool_name = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
            if tool_name not in _ALLOWED_TOOL_NAMES:
                self._orch.audit.log(
                    "mcp_tool_denied",
                    details={"client": client_label, "tool": tool_name, "reason": "İzin listesinde yok"},
                )
                return self._error(req_id, -32601, f"Bilinmeyen veya izin verilmeyen MCP aracı: {tool_name}")
            if not isinstance(arguments, dict):
                return self._error(req_id, -32602, "Araç argümanları JSON nesnesi olmalıdır.")
            result_data, is_error = self._dispatch_tool(tool_name, arguments, client_label=client_label)
            return self._ok(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(redact_object(result_data), ensure_ascii=False, indent=2),
                        }
                    ],
                    "structuredContent": redact_object(result_data),
                    "isError": is_error,
                },
            )

        return self._error(req_id, -32601, f"Desteklenmeyen MCP yöntemi: {method}")

    def _dispatch_tool(
        self,
        name: str,
        args: dict[str, Any],
        *,
        client_label: str,
    ) -> tuple[dict[str, Any], bool]:
        self._orch.audit.log(
            "mcp_tool_called",
            task_id=str(args.get("task_id")) if args.get("task_id") else None,
            details={"client": client_label, "tool": name},
        )

        if name == "submit_task":
            try:
                # MCP üzerinden ücretli API bayrağı doğrudan etkinleştirilemez; güvenlik kapısı uygulanır
                envelope = TaskEnvelope.from_dict(
                    {
                        "title": args.get("title") or str(args.get("goal", ""))[:60],
                        "goal": args.get("goal", ""),
                        "workspace_path": args.get("workspace_path", ""),
                        "acceptance_criteria": args.get("acceptance_criteria") or [],
                        "planned_steps": args.get("planned_steps") or [],
                        "dedupe_key": args.get("dedupe_key"),
                        "allow_paid": False,
                        "metadata": {"source": "mcp", "client": client_label},
                    }
                )
                task_id = self._orch.submit_task(envelope, enforce_approval_check=True, plan=args.get("plan"))
                row = self._orch.task_store.get_task_row(task_id) or {}
                needs_approval = row.get("status") == TaskStatus.NEEDS_APPROVAL
                approval_reason = self._orch.task_store.task_approval_reason(task_id)
                return (
                    {
                        "ok": True,
                        "task_id": task_id,
                        "status": row.get("status", TaskStatus.QUEUED.value),
                        "needs_approval": needs_approval,
                        "approval_reason": approval_reason,
                    },
                    False,
                )
            except (
                ValueError,
                DuplicateTaskExecutionError,
                ProtectedPathError,
                WorkspaceBoundaryError,
                ConfigValidationError,
            ) as exc:
                self._orch.audit.log(
                    "mcp_tool_denied",
                    details={"client": client_label, "tool": name, "reason": redact_text(str(exc))},
                )
                return {"ok": False, "error": redact_text(str(exc))}, True

        if name == "get_task_status":
            task_id = str(args.get("task_id") or "").strip()
            row = self._orch.task_store.get_task_row(task_id)
            if row is None:
                return {"ok": False, "error": f"Görev bulunamadı: {task_id}"}, True
            env = redact_object(json.loads(row.pop("envelope_json")))
            return (
                {
                    "ok": True,
                    "task_id": task_id,
                    "title": env.get("title"),
                    "status": row["status"],
                    "current_provider": row.get("current_provider"),
                    "attempt_count": row.get("attempt_count"),
                    "handoff_count": row.get("handoff_count"),
                    "last_error_category": row.get("last_error_category"),
                    "last_error_message": row.get("last_error_message"),
                    "updated_at": row.get("updated_at"),
                    "plan": self._orch.plans.overview(task_id),
                },
                False,
            )

        if name == "list_tasks":
            status = str(args["status"]).strip() if args.get("status") else None
            limit = int(args.get("limit") or 50)
            tasks = self._orch.task_store.list_tasks(status=status, limit=limit)
            return {"ok": True, "count": len(tasks), "tasks": tasks}, False

        if name == "get_task_result":
            task_id = str(args.get("task_id") or "").strip()
            row = self._orch.task_store.get_task_row(task_id)
            if row is None:
                return {"ok": False, "error": f"Görev bulunamadı: {task_id}"}, True
            report = self._orch.task_store.get_report(task_id)
            return (
                {
                    "ok": True,
                    "task_id": task_id,
                    "status": row["status"],
                    "report": report,
                },
                False,
            )

        if name == "cancel_task":
            task_id = str(args.get("task_id") or "").strip()
            reason = str(args.get("reason") or "MCP üzerinden iptal edildi.")
            cancelled = self._orch.cancel_task(task_id, reason=reason)
            if not cancelled:
                return (
                    {
                        "ok": False,
                        "error": f"Görev iptal edilemedi (bulunamadı veya zaten tamamlanmış/iptal): {task_id}",
                    },
                    True,
                )
            return {"ok": True, "task_id": task_id, "status": TaskStatus.CANCELLED.value}, False

        if name == "get_provider_status":
            return {"ok": True, "providers": collect_provider_statuses(self._orch)}, False

        if name == "get_system_status":
            all_tasks = self._orch.task_store.list_tasks(limit=500)
            counts: dict[str, int] = {}
            for item in all_tasks:
                st = str(item["status"])
                counts[st] = counts.get(st, 0) + 1
            ports_file = self._orch.paths.memory_dir / "duru_runtime_ports.json"
            runtime_worker_active = False
            if ports_file.is_file():
                try:
                    ports_info = json.loads(ports_file.read_text(encoding="utf-8"))
                    hb = float(ports_info.get("heartbeat_epoch") or 0.0)
                    runtime_worker_active = (time.time() - hb) < 20.0
                except (OSError, ValueError, json.JSONDecodeError):
                    runtime_worker_active = False
            return (
                {
                    "ok": True,
                    "system": "Duru.ai",
                    "status": "healthy",
                    "runtime_worker_active": runtime_worker_active,
                    "dashboard_host": self._orch.config.dashboard_host,
                    "dashboard_port": self._orch.config.dashboard_port,
                    "mcp_host": self._orch.config.mcp_host,
                    "mcp_port": self._orch.config.mcp_port,
                    "allow_paid": self._orch.config.allow_paid,
                    "task_counts": counts,
                    "total_tasks": len(all_tasks),
                },
                False,
            )

        if name == "get_handoff_history":
            task_id = str(args.get("task_id") or "").strip()
            row = self._orch.task_store.get_task_row(task_id)
            if row is None:
                return {"ok": False, "error": f"Görev bulunamadı: {task_id}"}, True
            history = self._orch.task_store.get_handoff_history(task_id)
            return {"ok": True, "task_id": task_id, "handoffs": history}, False

        return {"ok": False, "error": f"Desteklenmeyen araç: {name}"}, True

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": redact_text(message)}}


class McpHttpServer:
    """Yalnızca `127.0.0.1` üzerinde çalışan Bearer doğrulamalı Streamable HTTP MCP sunucusu."""

    def __init__(
        self,
        mcp_server: DuruMcpServer,
        *,
        host: str = "127.0.0.1",
        port: int = 8766,
    ) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError(f"MCP HTTP sunucusu yalnızca loopback bağlanabilir: {host!r}")
        self._mcp = mcp_server
        self._host = host
        self._requested_port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    def start(self) -> None:
        """Arka plan iş parçacığında MCP HTTP sunucusunu başlatır."""
        if self._httpd is not None:
            return
        mcp = self._mcp

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                _ = (format, args)

            def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(redact_object(body), ensure_ascii=False).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def _check_security(self) -> bool:
                if not is_loopback_host_header(self.headers.get("Host")):
                    mcp._orch.audit.log("mcp_rebinding_blocked", details={"host": self.headers.get("Host")})
                    self._send_json(403, {"error": "Yalnızca yerel loopback Host kabul edilir."})
                    return False
                if not is_loopback_origin(self.headers.get("Origin")):
                    mcp._orch.audit.log("mcp_origin_blocked", details={"origin": self.headers.get("Origin")})
                    self._send_json(403, {"error": "Yalnızca yerel loopback Origin kabul edilir."})
                    return False
                if not mcp.auth_manager.verify_bearer(self.headers.get("Authorization")):
                    mcp._orch.audit.log("mcp_auth_failed", details={"path": self.path})
                    self._send_json(401, {"error": "Yetkisiz MCP erişimi (geçersiz veya eksik Bearer token)."})
                    return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    if not is_loopback_host_header(self.headers.get("Host")):
                        self._send_json(403, {"error": "Loopback gerekli"})
                        return
                    self._send_json(200, {"status": "ok", "service": "duru-mcp", "loopback_only": True})
                    return
                self._send_json(404, {"error": "Bulunamadı"})

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/mcp":
                    self._send_json(404, {"error": "Yalnızca /mcp ucu desteklenir."})
                    return
                if not self._check_security():
                    return
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    self._send_json(400, {"error": "Geçersiz Content-Length"})
                    return
                if length <= 0 or length > _MAX_HTTP_BODY_BYTES:
                    self._send_json(413, {"error": "İstek gövdesi boyutu sınır dışında."})
                    return
                raw = self.rfile.read(length)
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "Geçersiz JSON"})
                    return
                if not isinstance(payload, dict):
                    self._send_json(400, {"error": "JSON-RPC nesnesi bekleniyor."})
                    return

                response = mcp.handle_json_rpc(payload, client_label="http_mcp")
                if response is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(200, response)

        self._httpd = ThreadingHTTPServer((self._host, self._requested_port), _Handler)
        self._mcp.auth_manager.ensure_token()
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, name="duru-mcp-http", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """MCP HTTP sunucusunu temiz biçimde kapatır."""
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


def run_stdio(mcp_server: DuruMcpServer) -> None:
    """`stdio` üzerinden satır bazlı JSON-RPC 2.0 MCP döngüsünü çalıştırır."""
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            err = mcp_server._error(None, -32700, "Geçersiz JSON")
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(payload, dict):
            err = mcp_server._error(None, -32600, "JSON nesnesi bekleniyor")
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        response = mcp_server.handle_json_rpc(payload, client_label="stdio")
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()
