"""Faz 4.1 canlı MCP bağlantı ve kabul testi çalıştırıcısı.

Kullanım:
    python scripts/run_phase4_1_acceptance.py

Not:
    - Çalışan `DuruRuntime` sisteminin `http://127.0.0.1:8766/mcp` ucuna bağlanır.
    - Tüm dosya işlemleri yalnızca `${DURU_PROJECT_ROOT}` altında yapılır.
    - Token/API anahtarı değerlerini kesinlikle ekrana yazmaz.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from duru.core.config import load_config
from duru.core.errors import ErrorCategory
from duru.core.models import DuruPaths, HandoffPacket, TaskEnvelope
from duru.execution.orchestrator import TaskOrchestrator
from duru.governance.redaction import redact_object
from duru.interfaces.mcp.server import DuruMcpServer
from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult
from duru.providers.codex_cli import CodexPlusAdapter
from duru.providers.nvidia_nim import NvidiaNimAdapter
from duru.providers.antigravity_g035 import AntigravityG035Adapter
from duru.providers.registry import ProviderRegistry


class _QuotaSimG082Adapter(ProviderAdapter):
    """Yalnızca kabul testinde simüle kota hatası (`QUOTA_EXHAUSTED`) üretir."""

    provider_id = "antigravity_g082"
    display_name = "Antigravity G082 Pro (Simüle Kota Testi)"

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            can_edit_files=True,
            can_run_commands=True,
            supports_streaming=False,
            cost_tier="subscription",
        )

    def health_check(self) -> bool:
        return True

    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
    ) -> ProviderExecutionResult:
        _ = (envelope, handoff, workspace_dir)
        return ProviderExecutionResult(
            succeeded=False,
            summary="Simüle edilmiş Antigravity G082 kota aşımı.",
            error_category=ErrorCategory.QUOTA_ERROR,
            error_message="RESOURCE_EXHAUSTED: Simulated quota limit for Phase 4.1 handoff test",
            retry_after_seconds=60.0,
        )


def mcp_http_call(
    url: str,
    token: str,
    method: str,
    params: dict[str, object] | None = None,
    req_id: int = 1,
) -> dict[str, object]:
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def mcp_http_tool(
    url: str,
    token: str,
    tool_name: str,
    arguments: dict[str, object] | None = None,
    req_id: int = 1,
) -> dict[str, object]:
    res = mcp_http_call(
        url,
        token,
        "tools/call",
        {"name": tool_name, "arguments": arguments or {}},
        req_id=req_id,
    )
    return dict(res["result"]["structuredContent"])


def run_acceptance() -> dict[str, object]:
    token_file = ROOT / "memory" / "mcp_client_token.txt"
    if not token_file.is_file():
        raise RuntimeError(f"MCP token dosyası bulunamadı: {token_file} (Önce start_duru.ps1 çalıştırın)")
    token = token_file.read_text(encoding="utf-8").strip()
    mcp_url = "http://127.0.0.1:8766/mcp"

    ws_root = ROOT / "acceptance_workspace"
    ws_g082 = ws_root / "g082_live"
    ws_codex = ws_root / "quota_handoff_codex"
    for ws in (ws_g082, ws_codex):
        ws.mkdir(parents=True, exist_ok=True)
        stale = ws / "DURU_TEST.txt"
        if stale.exists():
            stale.unlink()

    # 1-2. Sistem ve sağlayıcı durumlarını canlı MCP HTTP üzerinden oku
    sys_status = mcp_http_tool(mcp_url, token, "get_system_status", req_id=10)
    prov_status = mcp_http_tool(mcp_url, token, "get_provider_status", req_id=11)

    # 3-5. Canlı G082 görevini MCP üzerinden oluştur, yürüt ve sonucu oku
    ts = int(time.time())
    submit_res = mcp_http_tool(
        mcp_url,
        token,
        "submit_task",
        {
            "title": "Faz 4.1 Canlı G082 Kabul Testi",
            "goal": (
                "Yalnızca bu çalışma alanında DURU_TEST.txt adlı bir dosya oluştur ve içine "
                "tam olarak DURU_AI_CONNECTION_OK yaz. Başka dosya oluşturma veya değiştirme."
            ),
            "workspace_path": str(ws_g082),
            "acceptance_criteria": [
                "DURU_TEST.txt dosyası mevcut olmalı ve içeriği DURU_AI_CONNECTION_OK olmalıdır."
            ],
            "planned_steps": ["DURU_TEST.txt dosyasını DURU_AI_CONNECTION_OK içeriğiyle oluştur."],
            "dedupe_key": f"phase41-g082-live-{ts}",
        },
        req_id=12,
    )
    g082_task_id = str(submit_res["task_id"])

    deadline = time.time() + 180.0
    g082_status_payload: dict[str, object] = {}
    while time.time() < deadline:
        g082_status_payload = mcp_http_tool(
            mcp_url, token, "get_task_status", {"task_id": g082_task_id}, req_id=13
        )
        st = str(g082_status_payload.get("status") or "")
        if st in {
            "COMPLETED",
            "FAILED",
            "HALTED_AUTH_ERROR",
            "HALTED_PAYMENT_REQUIRED",
            "HALTED_ALL_UNAVAILABLE",
            "CANCELLED",
        }:
            break
        time.sleep(1.5)

    g082_result = mcp_http_tool(
        mcp_url, token, "get_task_result", {"task_id": g082_task_id}, req_id=14
    )
    g082_file = ws_g082 / "DURU_TEST.txt"
    g082_file_content = g082_file.read_text(encoding="utf-8").strip() if g082_file.is_file() else None

    # 6-7. Simüle kota hatasında gerçek Codex ChatGPT Plus'a görev devri ve devir geçmişi
    with tempfile.TemporaryDirectory() as isolated_data:
        cfg = load_config(ROOT / "config" / "providers.toml")
        paths = DuruPaths(Path(isolated_data))
        reg = ProviderRegistry()
        reg.register(_QuotaSimG082Adapter())
        reg.register(CodexPlusAdapter())
        reg.register(NvidiaNimAdapter())
        reg.register(AntigravityG035Adapter())

        orch = TaskOrchestrator(paths=paths, config=cfg, registry=reg)
        mcp_srv = DuruMcpServer(orch)

        rpc_submit = mcp_srv.handle_json_rpc(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "submit_task",
                    "arguments": {
                        "title": "Faz 4.1 Simüle Kota -> Canlı Codex Devir Testi",
                        "goal": (
                            "Yalnızca bu çalışma alanında DURU_TEST.txt adlı bir dosya oluştur ve içine "
                            "tam olarak DURU_AI_CONNECTION_OK yaz. Başka dosya oluşturma veya değiştirme."
                        ),
                        "workspace_path": str(ws_codex),
                        "acceptance_criteria": [
                            "DURU_TEST.txt dosyası mevcut olmalı ve içeriği DURU_AI_CONNECTION_OK olmalıdır."
                        ],
                        "planned_steps": ["DURU_TEST.txt dosyasını DURU_AI_CONNECTION_OK içeriğiyle oluştur."],
                        "dedupe_key": f"phase41-codex-handoff-{ts}",
                    },
                },
            },
            client_label="acceptance_script",
        )
        handoff_task_id = str(rpc_submit["result"]["structuredContent"]["task_id"])
        orch.run_task(handoff_task_id)

        rpc_result = mcp_srv.handle_json_rpc(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {"name": "get_task_result", "arguments": {"task_id": handoff_task_id}},
            },
            client_label="acceptance_script",
        )
        rpc_handoffs = mcp_srv.handle_json_rpc(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {"name": "get_handoff_history", "arguments": {"task_id": handoff_task_id}},
            },
            client_label="acceptance_script",
        )
        handoff_result = rpc_result["result"]["structuredContent"]
        handoff_history = rpc_handoffs["result"]["structuredContent"]

    codex_file = ws_codex / "DURU_TEST.txt"
    codex_file_content = codex_file.read_text(encoding="utf-8").strip() if codex_file.is_file() else None

    summary = redact_object(
        {
            "system_status": sys_status,
            "provider_status": prov_status,
            "g082_live": {
                "submit": submit_res,
                "status": g082_status_payload,
                "result": g082_result,
                "file_path": str(g082_file),
                "file_content": g082_file_content,
            },
            "quota_handoff_codex_live": {
                "task_id": handoff_task_id,
                "result": handoff_result,
                "handoff_history": handoff_history,
                "file_path": str(codex_file),
                "file_content": codex_file_content,
            },
        }
    )
    return summary


def verify_chatgpt_plus_mcp() -> dict[str, object]:
    """Mevcut ChatGPT Plus oturumu üzerinden (`codex exec -c mcp_servers.duru_ai...`) yerel MCP araçlarını test eder."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL", "OPENAI_API_BASE"}
    }
    local_app = os.environ.get("LOCALAPPDATA", "")
    codex_bin = Path(local_app) / "Programs" / "OpenAI" / "Codex" / "bin" / "codex.exe"
    if not codex_bin.is_file():
        return {"ok": False, "error": f"codex.exe bulunamadı: {codex_bin}"}

    py_exe = Path(sys.executable).resolve().as_posix()
    root_posix = ROOT.as_posix()
    ws_dir = ROOT / "acceptance_workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)

    prompt = (
        "Duru.ai MCP araçlarını kullanarak yalnızca get_system_status ve "
        "get_provider_status çağır ve sonucu kısa Türkçe özetle. Başka dosya düzenleme."
    )
    cmd = [
        str(codex_bin),
        "exec",
        "--sandbox",
        "read-only",
        "--skip-git-repo-check",
        "--json",
        "-c",
        f'mcp_servers.duru_ai.command="{py_exe}"',
        "-c",
        f'mcp_servers.duru_ai.args=["-m","mcp_bridge","--root","{root_posix}","--stdio"]',
        "-c",
        f'mcp_servers.duru_ai.cwd="{root_posix}"',
        "-c",
        'mcp_servers.duru_ai.env={PYTHONUTF8="1",PYTHONIOENCODING="utf-8"}',
        "-c",
        'mcp_servers.duru_ai.default_tools_approval_mode="approve"',
        "-c",
        'mcp_servers.duru_ai.tools.submit_task.approval_mode="prompt"',
        "-c",
        'mcp_servers.duru_ai.tools.cancel_task.approval_mode="prompt"',
        "-C",
        str(ws_dir),
        "-",
    ]
    timed_out = False
    try:
        res = subprocess.run(
            cmd,
            env=env,
            input=prompt,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=60,
            check=False,
        )
        rc = res.returncode
        raw_stdout = res.stdout or ""
        raw_stderr = res.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = -1
        raw_stdout = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        raw_stderr = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )

    events: list[dict[str, object]] = []
    mcp_calls: list[dict[str, object]] = []
    final_messages: list[str] = []
    for raw_line in raw_stdout.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        events.append(obj)
        item = obj.get("item") if isinstance(obj, dict) else None
        if isinstance(item, dict):
            if item.get("type") == "mcp_tool_call":
                mcp_calls.append(
                    {
                        "server": item.get("server"),
                        "tool": item.get("tool"),
                        "status": item.get("status"),
                        "has_result": bool(item.get("result")),
                        "error": item.get("error"),
                    }
                )
            elif item.get("type") == "agent_message" and item.get("text"):
                final_messages.append(str(item.get("text")))

    completed_ok = [
        c for c in mcp_calls if c.get("status") == "completed" and c.get("has_result")
    ]
    return redact_object(
        {
            "ok": (not timed_out) and rc == 0 and len(completed_ok) >= 2,
            "timed_out": timed_out,
            "returncode": rc,
            "completed_mcp_calls": len(completed_ok),
            "mcp_calls": mcp_calls,
            "agent_messages": final_messages,
            "event_count": len(events),
            "events_tail": events[-5:],
            "stderr_tail": raw_stderr[-1500:] if raw_stderr else "",
        }
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Faz 4.1 Canlı Kabul Testi")
    parser.add_argument(
        "--verify-plus-mcp",
        action="store_true",
        help="ChatGPT Plus oturumu ile ephemeral MCP bağlantısını doğrula",
    )
    args = parser.parse_args()
    if args.verify_plus_mcp:
        print(json.dumps(verify_chatgpt_plus_mcp(), ensure_ascii=False, indent=2))
    else:
        print(json.dumps(run_acceptance(), ensure_ascii=False, indent=2))
