"""Faz 3.4.6.2 Aşama 2.6 — Final Runtime Mode Security Fix TDD Kabul Paketi (4 Test).

Kapsam:
    - CLI `--runtime-mode test` reddi ve varsayılan `staging` doğrulaması.
    - İzole testler için açık `RuntimeMode.TEST` uyumluluğu.
    - `DuruRuntime` ve `DashboardServer` varsayılan kurucularıyla canlı güvenlik
      kontrollerinin atlanamaması (`RuntimeMode.STAGING` fail-closed).
    - `ProviderRegistry.from_config()` Antigravity güvenlik bayraklarının `False` korunması.
"""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from duru.core.config import ProviderConfigEntry, SystemConfig, load_config
from duru.core.models import DuruPaths, PermissionLevel, RuntimeMode, TaskEnvelope
from duru.execution.orchestrator import TaskOrchestrator
from duru.interfaces.dashboard.server import DashboardSecurityConfigError, DashboardServer
from duru.operations import runtime_app
from duru.operations.runtime_app import DuruRuntime
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock


class Phase3462Stage26RuntimeModeTests(unittest.TestCase):
    """Faz 3.4.6.2 Aşama 2.6 — RuntimeMode CLI & Constructor güvenlik testleri."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.paths = DuruPaths(self.root / "runtime")
        self.ws = self.root / "workspace"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.cfg_path = self.root / "providers.toml"
        self.cfg_path.write_text(
            "[system]\n"
            "dashboard_host = '127.0.0.1'\n"
            "dashboard_port = 18765\n"
            "mcp_host = '127.0.0.1'\n"
            "mcp_port = 18766\n"
            "allow_paid = false\n",
            encoding="utf-8",
        )
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_orch(self) -> TaskOrchestrator:
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=1, max_retries=0),
            ),
        )
        return TaskOrchestrator(
            paths=self.paths,
            config=cfg,
            registry=ProviderRegistry(),
            clock=self.clock,
            ai_memory_source=None,
        )

    def test_runtime_cli_rejects_test_mode(self) -> None:
        parser = runtime_app.build_arg_parser()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["--runtime-mode", "test"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("invalid choice: 'test'", stderr_buf.getvalue())

        # Gerçek main() çağrısı da --runtime-mode test ile reddedilmeli
        stderr_buf2 = io.StringIO()
        with (
            patch("sys.argv", ["runtime_app", "--runtime-mode", "test"]),
            contextlib.redirect_stderr(stderr_buf2),
            self.assertRaises(SystemExit) as ctx2,
        ):
            runtime_app.main()
        self.assertEqual(ctx2.exception.code, 2)

    def test_runtime_cli_defaults_to_staging(self) -> None:
        parser = runtime_app.build_arg_parser()
        args = parser.parse_args([])
        self.assertEqual(args.runtime_mode, RuntimeMode.STAGING.value)

        args_prod = parser.parse_args(["--runtime-mode", "production"])
        self.assertEqual(args_prod.runtime_mode, RuntimeMode.PRODUCTION.value)

        # CLI main() varsayılan staging modunda PIN/authority olmadan fail-closed durur
        with (
            patch(
                "sys.argv",
                [
                    "runtime_app",
                    "--root",
                    str(self.root),
                    "--data-dir",
                    str(self.root / "rt_cli_default"),
                    "--config",
                    str(self.cfg_path),
                    "--no-worker",
                ],
            ),
            self.assertRaises(DashboardSecurityConfigError),
        ):
            runtime_app.main()

    def test_runtime_test_mode_remains_available_for_isolated_tests(self) -> None:
        rt = DuruRuntime(
            root=self.root,
            data_dir=self.root / "rt_isolated_test",
            config_path=self.cfg_path,
            start_worker=False,
            runtime_mode=RuntimeMode.TEST,
        )
        rt.dashboard._requested_port = 0
        rt.mcp_http._requested_port = 0
        self.assertEqual(rt.runtime_mode, RuntimeMode.TEST)
        self.assertEqual(rt.dashboard.runtime_mode, RuntimeMode.TEST)
        with self.assertRaises(AttributeError):
            rt.runtime_mode = RuntimeMode.STAGING  # type: ignore[misc]
        with self.assertRaises(AttributeError):
            rt.dashboard.runtime_mode = RuntimeMode.STAGING  # type: ignore[misc]

        rt.start()
        try:
            env = TaskEnvelope(title="İzole test", goal="Yeni python fonksiyon geliştir.", workspace_path=str(self.ws))
            tid = rt.orchestrator.submit_task(env)
            perms, *_ = rt.orchestrator._resolve_trusted_task_permissions(tid)
            self.assertEqual(perms, frozenset({PermissionLevel.READ_ONLY}))
        finally:
            rt.stop()

        # ProviderRegistry.from_config() her durumda Antigravity güvenlik bayraklarını False tutar
        staging_cfg = load_config(Path(__file__).resolve().parents[1] / "config" / "providers.toml")
        preg = ProviderRegistry.from_config(staging_cfg)
        agy = preg.get("antigravity_g082")
        self.assertIsNotNone(agy)
        self.assertFalse(getattr(agy, "_os_isolation_verified"))
        self.assertFalse(getattr(agy, "_readonly_boundary_verified"))

    def test_live_runtime_cannot_bypass_dashboard_security_by_default(self) -> None:
        # 1. DuruRuntime varsayılan runtime_mode=STAGING -> approval_authority/pin_store olmadan fail-closed
        with self.assertRaises(DashboardSecurityConfigError):
            DuruRuntime(
                root=self.root,
                data_dir=self.root / "rt_default_live",
                config_path=self.cfg_path,
                start_worker=False,
            )

        # 2. DashboardServer varsayılan runtime_mode=STAGING -> approval_authority/pin_store olmadan fail-closed
        orch = self._make_orch()
        with self.assertRaises(DashboardSecurityConfigError):
            DashboardServer(
                orch,
                config_path=self.cfg_path,
                host="127.0.0.1",
                port=0,
            )


if __name__ == "__main__":
    unittest.main()
