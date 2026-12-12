"""Faz 3 canlı sağlayıcı adaptörleri, güvenlik sınırları ve devir testleri."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from duru.core.config import ProviderConfigEntry, SystemConfig
from duru.core.errors import ErrorCategory, WorkspaceBoundaryError
from duru.data.lock_manager import validate_workspace_subpath
from duru.core.models import DuruPaths, PermissionLevel, TaskEnvelope, TaskStatus, VerificationCheckResult
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.process_manager import ManagedSubprocessRunner, ProcessResult
from duru.operations.rate_limiter import SlidingWindowRateLimiter
from duru.execution.verifier import VerificationRunner
from duru.providers.antigravity_cli import (
    AntigravityG082Adapter,
    parse_agy_error,
    parse_reset_duration_seconds,
)
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.nvidia_nim import (
    HttpTransportResponse,
    NvidiaNimAdapter,
    classify_nvidia_http_error,
)
from duru.execution.tool_executor import ControlledWorkspaceToolExecutor
from duru.providers.placeholders import OllamaLocalPlaceholder
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock


class _StubRunner(ManagedSubprocessRunner):
    """CLI ikilisi yerine senaryo bazlı süreç yanıtı döndüren test çalıştırıcısı."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def run(
        self,
        args,
        *,
        cwd: Path,
        env=None,
        timeout_seconds: float = 300.0,
        stdin_text: str | None = None,
    ) -> ProcessResult:
        self.calls.append(
            {
                "args": list(args),
                "cwd": cwd,
                "env": dict(env) if env is not None else {},
                "timeout_seconds": timeout_seconds,
                "stdin_text": stdin_text,
            }
        )
        return self._handler(list(args), cwd, dict(env) if env is not None else {}, stdin_text)


class Phase3ProviderTests(unittest.TestCase):
    """Faz 3 için zorunlu 10 yeni sağlayıcı, hız sınırı, güvenlik ve devir testi."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.paths = DuruPaths(self.base / "duru_runtime")
        self.workspace = self.base / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.clock = FakeClock()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_nvidia_completes_at_tool_round_limit_after_verified_write(self) -> None:
        entry = ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=3)

        def transport(_method, _url, _headers, payload, _timeout):
            self.assertEqual(payload["max_tokens"], 4096)
            tool_call = {
                "id": "write",
                "function": {
                    "name": "write_file",
                    "arguments": json.dumps({"path": "result.txt", "content": "Sonuç"}),
                },
            }
            return HttpTransportResponse(200, {}, json.dumps({
                "choices": [{"message": {"tool_calls": [tool_call]}}],
            }))

        registry = ProviderRegistry()
        registry.register(NvidiaNimAdapter(
            transport=transport,
            api_key_provider=lambda: "test-placeholder",
            max_tool_rounds=1,
        ))
        orch = TaskOrchestrator(
            paths=self.paths,
            config=SystemConfig(providers=(entry,)),
            registry=registry,
            clock=self.clock,
            sleep_fn=self.clock.advance,
        )
        task_id = orch.submit_task(TaskEnvelope(
            title="Araç turu sınırı",
            goal="result.txt üret",
            workspace_path=str(self.workspace),
            metadata={"expected_files": ["result.txt"]},
        ))
        orch.set_task_tool_policy(
            task_id,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(task_id)
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual((self.workspace / "result.txt").read_text(encoding="utf-8"), "Sonuç")

    def test_p3_01_antigravity_structured_error_parsing(self) -> None:
        quota_stderr = (
            'AGY_ERROR: {"short_error":"RESOURCE_EXHAUSTED (code 429): Individual quota reached. '
            'Resets in 2h30m15s.","status":"RESOURCE_EXHAUSTED","error_code":429,'
            '"code_kind":"http","retryable":true,"error_id":"err-1"}'
        )
        parsed_quota = parse_agy_error(quota_stderr, "", exit_code=3)
        self.assertIsNotNone(parsed_quota)
        self.assertEqual(parsed_quota.category, ErrorCategory.QUOTA_ERROR)
        self.assertEqual(parsed_quota.error_code, 429)
        self.assertEqual(parsed_quota.retry_after_seconds, 2 * 3600 + 30 * 60 + 15)
        self.assertEqual(parse_reset_duration_seconds("Resets in 119h10m40s"), 119 * 3600 + 640)

        auth_stderr = (
            'AGY_ERROR: {"short_error":"UNAUTHENTICATED (code 401): login expired",'
            '"status":"UNAUTHENTICATED","error_code":401,"code_kind":"http","retryable":false}'
        )
        parsed_auth = parse_agy_error(auth_stderr, "", exit_code=3)
        self.assertEqual(parsed_auth.category, ErrorCategory.AUTH_ERROR)

        conn_stderr = (
            'AGY_ERROR: {"short_error":"UNAVAILABLE (code 503): upstream unreachable",'
            '"status":"UNAVAILABLE","error_code":503,"code_kind":"http","retryable":true}'
        )
        parsed_conn = parse_agy_error(conn_stderr, "", exit_code=3)
        self.assertEqual(parsed_conn.category, ErrorCategory.CONNECTION_ERROR)

        json_err = parse_agy_error("", '{"status":"ERROR","message":"task failed"}', exit_code=1)
        self.assertEqual(json_err.category, ErrorCategory.RUNTIME_ERROR)

    def test_p3_02_codex_excluded_and_g035_removed_from_task_chain(self) -> None:
        reg = ProviderRegistry()
        for forbidden_id in ("antigravity_g035", "codex_plus"):
            with self.assertRaises(ValueError):
                reg.register(MockProvider(forbidden_id))

        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1),
                ProviderConfigEntry(id="codex_plus", display_name="Codex", priority=2),
                ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=3),
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=4),
                ProviderConfigEntry(id="antigravity_g035", display_name="G035", priority=5),
            ),
        )
        self.assertEqual(
            [p.id for p in cfg.ordered_providers()],
            ["antigravity_g082", "nvidia_nim", "ollama_local"],
        )
        self.assertFalse(ProviderConfigEntry(id="codex_plus", display_name="Codex", priority=2).is_auto_eligible(allow_paid=False))
        self.assertFalse(ProviderConfigEntry(id="antigravity_g035", display_name="G035", priority=5).is_auto_eligible(allow_paid=False))

    def test_p3_03_nvidia_http_error_classification(self) -> None:
        cat_429, retry_after, _ = classify_nvidia_http_error(
            429, '{"error":"rate limit"}', {"Retry-After": "12"}
        )
        self.assertEqual(cat_429, ErrorCategory.QUOTA_ERROR)
        self.assertEqual(retry_after, 12.0)

        cat_402, _, _ = classify_nvidia_http_error(402, '{"detail":"Payment required"}', {})
        self.assertEqual(cat_402, ErrorCategory.PAYMENT_REQUIRED)

        cat_401, _, _ = classify_nvidia_http_error(401, "Invalid API key", {})
        self.assertEqual(cat_401, ErrorCategory.AUTH_ERROR)

        cat_deg, _, _ = classify_nvidia_http_error(
            400, '{"detail":"Function id xyz: degraded function cannot be invoked"}', {}
        )
        self.assertEqual(cat_deg, ErrorCategory.CONNECTION_ERROR)

        cat_503, _, _ = classify_nvidia_http_error(503, "Service unavailable", {})
        self.assertEqual(cat_503, ErrorCategory.CONNECTION_ERROR)

    def test_p3_04_provider_rate_limit_control(self) -> None:
        limiter = SlidingWindowRateLimiter(
            rpm_limit=3,
            hard_ceiling_rpm=40,
            window_seconds=60.0,
            clock=self.clock,
            sleep_fn=self.clock.advance,
        )
        self.assertEqual(limiter.acquire(), 0.0)
        self.assertEqual(limiter.acquire(), 0.0)
        self.assertEqual(limiter.acquire(), 0.0)
        # 4. istek 60 sn pencere dolana kadar bekleme yapmalı
        waited = limiter.acquire()
        self.assertGreaterEqual(waited, 59.0)

        # Sağlayıcı başlığı daha düşük bir limit bildirirse aşağı çekilmeli, üstüne çıkmamalı
        self.assertEqual(limiter.adapt_from_headers({"x-ratelimit-limit-requests": "2"}), 2)
        self.assertEqual(limiter.lower_limit(100), 2)

    def test_p3_05_process_timeout_and_safe_termination(self) -> None:
        runner = ManagedSubprocessRunner()
        res = runner.run(
            [sys.executable, "-c", "import time; print('started', flush=True); time.sleep(30)"],
            cwd=self.workspace,
            timeout_seconds=0.3,
        )
        self.assertTrue(res.timed_out)
        self.assertTrue(res.terminated_cleanly)
        self.assertLess(res.duration_seconds, 8.0)

    def test_p3_06_paid_service_transition_blocked(self) -> None:
        # 1) NVIDIA 402 -> HALTED_PAYMENT_REQUIRED
        def transport_402(_method, _url, _headers, _payload, _timeout):
            return HttpTransportResponse(
                status_code=402,
                headers={},
                body_text='{"detail":"Payment required: credits depleted"}',
            )

        nim = NvidiaNimAdapter(
            transport=transport_402,
            api_key_provider=lambda: "nvapi-" "dummyKey1234567890",
        )
        paid_mock = MockProvider(
            "paid_backup",
            cost_tier="paid_api",
            actions=[ScriptedAction(succeeded=True)],
        )
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=1, cost_tier="free_tier"),
                ProviderConfigEntry(id="paid_backup", display_name="Paid", priority=2, cost_tier="paid_api"),
            ),
        )
        reg = ProviderRegistry()
        reg.register(nim)
        reg.register(paid_mock)

        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
        task_id = orch.submit_task(
            TaskEnvelope(title="Ücret engeli", goal="Ücretliye geçme", workspace_path=str(self.workspace))
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.HALTED_PAYMENT_REQUIRED)
        self.assertEqual(report.failure_category, ErrorCategory.PAYMENT_REQUIRED)
        self.assertEqual(len(paid_mock.calls), 0)

    def test_p3_07_secret_leak_prevention(self) -> None:
        dummy_nv = "nvapi-" "dummySecretForLeakTest12345"
        dummy_sk = "sk-" "dummyBearerSecretForLeakTest12345"

        def transport_err(_method, _url, _headers, _payload, _timeout):
            return HttpTransportResponse(
                status_code=401,
                headers={},
                body_text=f"Unauthorized for Authorization: Bearer {dummy_nv} and {dummy_sk}",
            )

        nim = NvidiaNimAdapter(
            transport=transport_err,
            api_key_provider=lambda: dummy_nv,
        )
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=1),),
        )
        reg = ProviderRegistry()
        reg.register(nim)
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
        task_id = orch.submit_task(
            TaskEnvelope(title="Sır sızıntı testi", goal="Anahtar sızmasın", workspace_path=str(self.workspace))
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.HALTED_AUTH_REQUIRED)
        self.assertNotIn(dummy_nv, report.failure_reason or "")
        self.assertNotIn(dummy_sk, report.failure_reason or "")
        audit_text = self.paths.audit_log_path.read_text(encoding="utf-8")
        self.assertNotIn(dummy_nv, audit_text)
        self.assertNotIn(dummy_sk, audit_text)
        self.assertIn("<REDACTED>", audit_text)

    def test_p3_08_workspace_escape_and_junction_blocked(self) -> None:
        outside_dir = self.base / "outside_secret_zone"
        outside_dir.mkdir(parents=True, exist_ok=True)
        (outside_dir / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")

        executor = ControlledWorkspaceToolExecutor(self.workspace)

        # 1) .. path traversal engellenmeli
        res_dotdot = json.loads(
            executor.execute_tool_call("read_file", {"path": "../outside_secret_zone/secret.txt"})
        )
        self.assertFalse(res_dotdot["ok"])

        # 2) İzin verilmeyen shell/komut aracı reddedilmeli
        res_shell = json.loads(
            executor.execute_tool_call("run_terminal", {"command": "whoami"})
        )
        self.assertFalse(res_shell["ok"])

        # 3) Windows NTFS junction üzerinden çalışma alanı dışına çıkış engellenmeli
        junction_path = self.workspace / "escape_junction"
        mk_res = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction_path), str(outside_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if mk_res.returncode == 0 and junction_path.exists():
            with self.assertRaises(WorkspaceBoundaryError):
                validate_workspace_subpath(self.workspace, "escape_junction/secret.txt")
            res_junc = json.loads(
                executor.execute_tool_call("read_file", {"path": "escape_junction/secret.txt"})
            )
            self.assertFalse(res_junc["ok"])

    def test_p3_09_cross_provider_handoff_chain(self) -> None:
        # Adım 1: Antigravity simülasyonu part1.py yazar sonra AGY_ERROR quota verir
        agy_exe = self.base / "fake_agy.exe"
        agy_exe.write_text("stub", encoding="utf-8")

        def agy_handler(args, cwd: Path, _env, _stdin):
            if args[1] == "--version":
                return ProcessResult(0, "1.5.14", "", False, 0.01, 101, True)
            (cwd / "part1.py").write_text("VALUE = 21\n", encoding="utf-8")
            return ProcessResult(
                3,
                "",
                'AGY_ERROR: {"short_error":"RESOURCE_EXHAUSTED (code 429): quota reached","status":"RESOURCE_EXHAUSTED","error_code":429,"code_kind":"http","retryable":true}',
                False,
                0.05,
                102,
                True,
            )

        agy = AntigravityG082Adapter(
            binary_path=str(agy_exe),
            account_confirmed_by_user=True,
            runner=_StubRunner(agy_handler),
            os_isolation_verified=True,
        )

        # Adım 2: NVIDIA NIM sahte transport ile HandoffPacket'i alır, tool_call ile part2.py yazar ancak sonra 503 ağ hatası alır
        nim_round = {"count": 0}

        def nim_transport(_method, _url, _headers, payload, _timeout):
            nim_round["count"] += 1
            if nim_round["count"] == 1:
                user_msg = payload["messages"][1]["content"]
                assert "part1.py" in user_msg
                assert "Gorev Kimligi:" in user_msg
                return HttpTransportResponse(
                    status_code=200,
                    headers={"x-ratelimit-limit-requests": "30"},
                    body_text=json.dumps(
                        {
                            "choices": [
                                {
                                    "message": {
                                        "content": "",
                                        "tool_calls": [
                                            {
                                                "id": "call_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "write_file",
                                                    "arguments": json.dumps(
                                                        {
                                                            "path": "part2.py",
                                                            "content": "from part1 import VALUE\nDOUBLE = VALUE * 2\n",
                                                        }
                                                    ),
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
                status_code=503,
                headers={"x-ratelimit-limit-requests": "30"},
                body_text='{"detail":"503 temporarily unavailable"}',
            )

        nim = NvidiaNimAdapter(
            transport=nim_transport,
            api_key_provider=lambda: "nvapi-" "dummyTestKey1234567890",
            http_max_retries=0,
            rate_limiter=SlidingWindowRateLimiter(
                rpm_limit=30, clock=self.clock, sleep_fn=self.clock.advance
            ),
        )

        # Adım 3: Zincirin son halkası Ollama devralır ve önceki dosyaları bozmadan part3.py ile bitirir
        def verify_handoff_to_ollama(_env: TaskEnvelope, handoff, ws: Path) -> None:
            assert handoff is not None
            assert "part1.py" in handoff.file_checksums
            assert "part2.py" in handoff.file_checksums
            assert (ws / "part1.py").is_file()
            assert (ws / "part2.py").is_file()

        ollama = MockProvider(
            "ollama_local",
            cost_tier="free_tier",
            actions=[
                ScriptedAction(
                    succeeded=True,
                    summary="Ollama yerel model son adımı tamamladı.",
                    files_to_write={"part3.py": "from part2 import DOUBLE\nFINAL = DOUBLE\n"},
                    completed_steps=["part_2"],
                    on_execute=verify_handoff_to_ollama,
                )
            ],
        )

        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            allow_paid=False,
            providers=(
                ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1, max_retries=0),
                ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=2, max_retries=0),
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=3, max_retries=0),
            ),
        )
        reg = ProviderRegistry()
        for p in (agy, nim, ollama):
            reg.register(p)

        def check_both_parts(_env, ws: Path) -> VerificationCheckResult:
            ok = (ws / "part1.py").is_file() and (ws / "part2.py").is_file() and (ws / "part3.py").is_file()
            return VerificationCheckResult("both_parts_exist", ok, "part1, part2 ve part3 mevcut" if ok else "eksik")

        orch = TaskOrchestrator(
            paths=self.paths,
            config=cfg,
            registry=reg,
            verifier=VerificationRunner([check_both_parts]),
            clock=self.clock,
            sleep_fn=self.clock.advance,
        )
        task_id = orch.submit_task(
            TaskEnvelope(
                title="3'lü zincir devri (G082 -> NVIDIA -> Ollama)",
                goal="part1.py ve part2.py oluştur",
                workspace_path=str(self.workspace),
                acceptance_criteria=["part1.py korunmalı", "part2.py oluşturulmalı"],
                planned_steps=["part_1", "part_2"],
            )
        )
        orch.set_task_tool_policy(
            task_id,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "ollama_local")
        self.assertEqual(report.handoff_count, 2)
        self.assertEqual((self.workspace / "part1.py").read_text(encoding="utf-8"), "VALUE = 21\n")
        self.assertTrue((self.workspace / "part2.py").is_file())
        self.assertTrue((self.workspace / "part3.py").is_file())

        latest_handoff = orch.task_store.get_latest_handoff(task_id)
        self.assertIsNotNone(latest_handoff)
        self.assertEqual(latest_handoff.task_id, task_id)
        self.assertEqual(latest_handoff.original_goal, "part1.py ve part2.py oluştur")
        self.assertIn("part1.py", latest_handoff.file_checksums)
        self.assertIsInstance(latest_handoff.test_results, list)

    def test_p3_10_ollama_unavailable_halts_safely_as_last_resort(self) -> None:
        ollama_placeholder = OllamaLocalPlaceholder()
        self.assertFalse(ollama_placeholder.health_check())
        direct_res = ollama_placeholder.execute(
            TaskEnvelope(title="Direkt", goal="Deneme", workspace_path=str(self.workspace)),
            None,
            self.workspace,
        )
        self.assertFalse(direct_res.succeeded)
        self.assertEqual(direct_res.error_category, ErrorCategory.POLICY_BLOCK)

        p1 = MockProvider(
            "antigravity_g082",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="429 quota",
                    status_code=429,
                )
            ],
        )
        p2 = MockProvider(
            "nvidia_nim",
            actions=[
                ScriptedAction(
                    succeeded=False,
                    error_category=ErrorCategory.QUOTA_ERROR,
                    error_message="429 nim rate limit",
                    status_code=429,
                )
            ],
        )
        cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            providers=(
                ProviderConfigEntry(id="antigravity_g082", display_name="G082", priority=1, max_retries=0),
                ProviderConfigEntry(id="nvidia_nim", display_name="NIM", priority=2, max_retries=0),
                ProviderConfigEntry(id="ollama_local", display_name="Ollama", priority=3, max_retries=1),
            ),
        )
        reg = ProviderRegistry()
        reg.register(p1)
        reg.register(p2)
        reg.register(ollama_placeholder)
        orch = TaskOrchestrator(paths=self.paths, config=cfg, registry=reg, clock=self.clock)
        task_id = orch.submit_task(
            TaskEnvelope(title="Son seçenek Ollama", goal="Ollama kapalıysa güvenli dur", workspace_path=str(self.workspace))
        )
        report = orch.run_task(task_id)

        self.assertEqual(report.status, TaskStatus.FAILED_NO_PROVIDER)
        self.assertIsNone(report.final_provider)
        attempt_providers = [a["provider_id"] for a in report.provider_attempts]
        self.assertEqual(attempt_providers, ["antigravity_g082", "nvidia_nim", "ollama_local"])
        self.assertEqual(report.provider_attempts[-1]["outcome"], "health_check_failed")


if __name__ == "__main__":
    unittest.main()
