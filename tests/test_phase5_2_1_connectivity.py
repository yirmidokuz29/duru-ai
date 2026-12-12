"""Faz 5.2.1 yerel bağlantı teşhisi, auth/timeout ayrımı ve Codex sandbox sınırı testleri."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from duru.core.config import ProviderConfigEntry, SystemConfig
from duru.core.errors import ErrorCategory, classify_error
from duru.core.models import DuruPaths, RuntimeMode, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.process_manager import ManagedSubprocessRunner, ProcessResult
from duru.operations.runtime_app import DuruRuntime
from duru.interfaces.mcp.server import DuruMcpServer, collect_provider_statuses
from duru.providers.antigravity_cli import AntigravityG082Adapter, is_ambiguous_agy_auth_timeout
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeAgyRunner(ManagedSubprocessRunner):
    def __init__(self, *, session_valid: bool) -> None:
        self.session_valid = session_valid

    def run(
        self,
        args,
        *,
        cwd: Path,
        env=None,
        timeout_seconds: float = 300.0,
        stdin_text: str | None = None,
    ) -> ProcessResult:
        _ = (cwd, env, timeout_seconds, stdin_text)
        argv = list(args)
        if "--version" in argv:
            return ProcessResult(0, "1.5.22\n", "", False, 0.05, 1001, True)
        if "models" in argv:
            if self.session_valid:
                return ProcessResult(0, "gemini-4-carbon-medium\tGemini 4 Carbon\n", "", False, 0.1, 1002, True)
            return ProcessResult(1, "", "UNAUTHENTICATED: not logged in", False, 0.1, 1002, True)
        return ProcessResult(
            1,
            '{"status":"ERROR","message":"authentication failed or timed out"}',
            "",
            False,
            60.0,
            1003,
            True,
        )


class Phase521ConnectivityTests(unittest.TestCase):
    """Faz 5.2.1 bağlantı teşhis ve sınıflandırma testleri."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.paths = DuruPaths(self.base / "runtime")
        self.workspace = self.base / "ws"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_p521_01_ambiguous_agy_auth_or_timeout_with_valid_session_is_timeout(self) -> None:
        self.assertTrue(is_ambiguous_agy_auth_timeout("authentication failed or timed out"))
        self.assertFalse(
            is_ambiguous_agy_auth_timeout(
                "UNAUTHENTICATED: login expired",
                status="UNAUTHENTICATED",
                error_code=401,
            )
        )
        self.assertEqual(
            classify_error(message="authentication failed or timed out"),
            ErrorCategory.TIMEOUT_ERROR,
        )
        self.assertEqual(
            classify_error(status_code=401, message="authentication failed or timed out"),
            ErrorCategory.AUTH_ERROR,
        )

        with patch("duru.providers.antigravity_cli.resolve_agy_binary", return_value="C:/agy.exe"):
            agy = AntigravityG082Adapter(runner=_FakeAgyRunner(session_valid=True), readonly_boundary_verified=True)
            nim = MockProvider(
                "nvidia_nim",
                cost_tier="free_tier",
                actions=[
                    ScriptedAction(
                        succeeded=True,
                        summary="NVIDIA NIM devraldı.",
                        files_to_write={"out.txt": "OK"},
                    )
                ],
            )
            cfg = SystemConfig(
                dashboard_host="127.0.0.1",
                auth_error_policy="safe_halt",
                providers=(
                    ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1, max_retries=0),
                    ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=2, max_retries=0),
                ),
            )
            reg = ProviderRegistry()
            reg.register(agy)
            reg.register(nim)
            orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
            tid = orch.submit_task(
                TaskEnvelope(title="Belirsiz timeout", goal="out.txt üret", workspace_path=str(self.workspace))
            )
            report = orch.run_task(tid)

        # Oturum geçerliyken HALTED_AUTH_REQUIRED olmamalı; TIMEOUT_ERROR ile NVIDIA NIM'e devredilmeli!
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "nvidia_nim")
        self.assertEqual(report.provider_attempts[0]["error_category"], ErrorCategory.TIMEOUT_ERROR.value)

    def test_p521_02_invalid_g082_session_preserves_auth_safe_halt(self) -> None:
        with (
            patch("duru.providers.antigravity_cli.resolve_agy_binary", return_value="C:/agy.exe"),
            patch.dict("os.environ", {"USERNAME": "test_user"}, clear=False),
        ):
            agy = AntigravityG082Adapter(runner=_FakeAgyRunner(session_valid=False), readonly_boundary_verified=True)
            nim = MockProvider("nvidia_nim", actions=[ScriptedAction(succeeded=True)])
            cfg = SystemConfig(
                dashboard_host="127.0.0.1",
                auth_error_policy="safe_halt",
                providers=(
                    ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1, max_retries=0),
                    ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=2, max_retries=0),
                ),
            )
            reg = ProviderRegistry()
            reg.register(agy)
            reg.register(nim)
            orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
            tid = orch.submit_task(
                TaskEnvelope(title="Gerçek auth hatası", goal="Güvenli duruş", workspace_path=str(self.workspace))
            )
            report = orch.run_task(tid)

        self.assertEqual(report.status, TaskStatus.HALTED_AUTH_REQUIRED)
        self.assertEqual(report.failure_category, ErrorCategory.AUTH_ERROR)
        self.assertEqual(len(nim.calls), 0)

    def test_p521_03_codex_excluded_from_chain_and_health_checks(self) -> None:
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            providers=(
                ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1, max_retries=0),
                ProviderConfigEntry(id="codex_plus", display_name="Codex", priority=2, max_retries=0),
                ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=3, max_retries=0),
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=4, max_retries=0),
            ),
        )
        reg = ProviderRegistry()
        reg.register(
            MockProvider(
                "antigravity_g082",
                actions=[
                    ScriptedAction(
                        succeeded=False,
                        error_category=ErrorCategory.QUOTA_ERROR,
                        error_message="429 quota",
                    )
                ],
            )
        )
        reg.register(
            MockProvider(
                "nvidia_nim",
                actions=[ScriptedAction(succeeded=True, files_to_write={"done.txt": "ok"})],
            )
        )
        reg.register(MockProvider("ollama_local"))
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)

        statuses = collect_provider_statuses(orch)
        self.assertEqual([s["id"] for s in statuses], ["antigravity_g082", "nvidia_nim", "ollama_local"])

        tid = orch.submit_task(
            TaskEnvelope(title="Codex devre dışı zincir", goal="done.txt yaz", workspace_path=str(self.workspace))
        )
        report = orch.run_task(tid)
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "nvidia_nim")
        self.assertNotIn("codex_plus", [a["provider_id"] for a in report.provider_attempts])

    def test_p521_04_runtime_heartbeat_reported_in_mcp_system_status(self) -> None:
        cfg_path = self.base / "providers.toml"
        cfg_path.write_text((REPO_ROOT / "config" / "providers.toml").read_text(encoding="utf-8"), encoding="utf-8")
        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082"))

        rt = DuruRuntime(
            root=REPO_ROOT,
            data_dir=self.base / "rt_data",
            config_path=cfg_path,
            registry=reg,
            start_worker=False,
            runtime_mode=RuntimeMode.TEST,
        )
        rt.dashboard._requested_port = 0
        rt.mcp_http._requested_port = 0
        rt.start()
        try:
            mcp = DuruMcpServer(rt.orchestrator)
            resp = mcp.handle_json_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "get_system_status", "arguments": {}},
                }
            )
            sc = resp["result"]["structuredContent"]
            self.assertTrue(sc["ok"])
            self.assertTrue(sc["runtime_worker_active"])
        finally:
            rt.stop()


if __name__ == "__main__":
    unittest.main()
