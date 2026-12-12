"""Faz 5.3 Bağımsız Kabul ve Dayanıklılık Test Paketi (10 Senaryo).

Tüm testler yalnızca izole geçici dizinlerde (`tempfile.TemporaryDirectory`)
çalışır; üretim veritabanına, üretim yapılandırmasına ve çalışan servislere
kesinlikle dokunmaz.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from duru.governance import ai_memory_trust
from duru.intelligence.ai_memory_startup import DOCUMENTS, SOURCE
from duru.core.config import ConfigValidationError, ProviderConfigEntry, SystemConfig, load_config
from duru.core.errors import DuplicateTaskExecutionError, ErrorCategory
from duru.core.models import DuruPaths, PermissionLevel, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.nvidia_nim import HttpTransportResponse, NvidiaNimAdapter
from duru.providers.ollama_local import OLLAMA_DEFAULT_MODEL, OllamaLocalAdapter
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock

STAGING_ROOT = Path(__file__).resolve().parents[1]


def _read_audit_events(paths: DuruPaths, task_id: str | None = None) -> list[dict[str, Any]]:
    if not paths.audit_log_path.is_file():
        return []
    events: list[dict[str, Any]] = []
    for line in paths.audit_log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if task_id is None or rec.get("task_id") == task_id:
            events.append(rec)
    return events


class Phase53IndependentAcceptanceTests(unittest.TestCase):
    """Faz 5.3 bağımsız kabul ve dayanıklılık doğrulaması (10 senaryo)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.paths = DuruPaths(self.base / "runtime_state")
        self.workspace = self.base / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.clock = FakeClock()

        self.ai_memory_copy = self.base / "ai_memory_fixture"
        self._synthetic_protocol = (
            "# Sentetik AI-Memory Başlangıç Protokolü\n\n"
            "## 1. Kırmızı Kural (Anayasa)\n"
            "Test amaçlı sentetik Kırmızı Kural metni.\n\n"
            "## 2. Koruma [AIM-V2-PROTECT]\n"
            "Sentetik koruma maddesi.\n\n"
            "## 3. Katalog [AIM-V2-CATALOG]\n"
            "Sentetik katalog maddesi.\n\n"
            "## 4. Kişisel [AIM-V2-PERSONAL]\n"
            "Sentetik kişisel madde.\n"
        )
        for idx, rel in enumerate(DOCUMENTS):
            dst = self.ai_memory_copy / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            content = self._synthetic_protocol if idx == 0 else f"# Sentetik Belge {idx}\nTest fikstürü.\n"
            dst.write_text(content, encoding="utf-8")
        headings = list(re.finditer(r"^## (.+)$", self._synthetic_protocol, re.MULTILINE))
        tail = re.sub(r"^## \d+\. ", "## ", self._synthetic_protocol[headings[-3].start():], flags=re.MULTILINE)
        self._expected_red = ai_memory_trust.digest(ai_memory_trust.red_rule(self._synthetic_protocol))
        self._expected_legacy = ai_memory_trust.digest(tail)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _chain_config(self) -> SystemConfig:
        return SystemConfig(
            dashboard_host="127.0.0.1",
            dashboard_port=8765,
            allow_paid=False,
            auth_error_policy="safe_halt",
            max_total_attempts_per_task=7,
            max_handoffs_per_task=3,
            lease_ttl_seconds=60,
            providers=(
                ProviderConfigEntry(
                    id="antigravity_g082",
                    display_name="Antigravity G082 Pro",
                    priority=1,
                    cost_tier="subscription",
                    max_retries=1,
                    backoff_seconds=0.0,
                ),
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="NVIDIA API",
                    priority=2,
                    cost_tier="free_tier",
                    max_retries=2,
                    backoff_seconds=0.0,
                    http_max_retries=0,
                ),
                ProviderConfigEntry(
                    id="ollama_local",
                    display_name="Ollama Yerel Model",
                    priority=3,
                    cost_tier="free_tier",
                    max_retries=1,
                    backoff_seconds=0.0,
                    http_max_retries=0,
                ),
            ),
        )

    def _emit_telemetry(self, scenario: str, data: dict[str, Any]) -> None:
        print(f"[ACCEPTANCE:{scenario}] " + json.dumps(data, ensure_ascii=False))

    def test_s01_g082_quota_to_nvidia_nim(self) -> None:
        """Senaryo 1: G082 kota hatası (429/QUOTA_ERROR) -> NVIDIA NIM devri ve başarı."""
        def nvidia_transport(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/models"):
                return HttpTransportResponse(200, {}, json.dumps({"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]}))
            return HttpTransportResponse(
                200,
                {},
                json.dumps({
                    "choices": [{"message": {"role": "assistant", "content": "NVIDIA NIM görevi tamamladı."}}]
                }),
            )

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.QUOTA_ERROR, error_message="HTTP 429 quota exceeded", status_code=429)
        ]))
        reg.register(NvidiaNimAdapter(api_key_provider=lambda: "nvapi-test-only", transport=nvidia_transport, http_max_retries=0))

        orch = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg, clock=self.clock)
        tid = orch.submit_task(TaskEnvelope(title="S01 G082->NVIDIA", goal="Kota devri testi", workspace_path=str(self.workspace)))
        report = orch.run_task(tid)
        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "nvidia_nim")
        self.assertEqual(report.handoff_count, 1)
        self.assertEqual([a["provider_id"] for a in report.provider_attempts], ["antigravity_g082", "nvidia_nim"])
        self.assertEqual(report.provider_attempts[0]["error_category"], ErrorCategory.QUOTA_ERROR.value)
        self.assertEqual(row["status"], TaskStatus.COMPLETED.value)
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(row["lease_expires_at"])
        self.assertGreaterEqual(len(events), 3)

        self._emit_telemetry("S01", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [a.get("error_category") for a in report.provider_attempts],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row["lease_owner"] is None and row["lease_expires_at"] is None,
            "audit_events": len(events),
            "output": report.final_provider,
        })

    def test_s02_nvidia_quota_to_ollama(self) -> None:
        """Senaryo 2: NVIDIA NIM kota hatası (HTTP 429) -> Ollama devri ve başarı."""
        def nvidia_429(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/models"):
                return HttpTransportResponse(200, {}, json.dumps({"data": [{"id": "nvidia/nemotron-3.5-lightning-30b-a3b"}]}))
            return HttpTransportResponse(429, {"Retry-After": "60"}, json.dumps({"error": "Too many requests"}))

        def ollama_ok(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            return HttpTransportResponse(
                200,
                {},
                json.dumps({"message": {"role": "assistant", "content": "Ollama yerel model görevi tamamladı."}, "done": True}),
            )

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.QUOTA_ERROR, error_message="G082 quota", status_code=429)
        ]))
        reg.register(NvidiaNimAdapter(api_key_provider=lambda: "nvapi-test-only", transport=nvidia_429, http_max_retries=0))
        reg.register(OllamaLocalAdapter(transport=ollama_ok, http_max_retries=0))

        orch = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg, clock=self.clock)
        tid = orch.submit_task(TaskEnvelope(title="S02 NVIDIA->Ollama", goal="Zincir devri testi", workspace_path=str(self.workspace)))
        report = orch.run_task(tid)
        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "ollama_local")
        self.assertEqual(report.handoff_count, 2)
        self.assertEqual([a["provider_id"] for a in report.provider_attempts], ["antigravity_g082", "nvidia_nim", "ollama_local"])
        self.assertEqual(report.provider_attempts[1]["error_category"], ErrorCategory.QUOTA_ERROR.value)
        self.assertEqual(row["status"], TaskStatus.COMPLETED.value)
        self.assertIsNone(row["lease_owner"])

        self._emit_telemetry("S02", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [a.get("error_category") for a in report.provider_attempts],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row["lease_owner"] is None,
            "audit_events": len(events),
            "output": report.final_provider,
        })

    def test_s03_ollama_connection_drop_mid_task(self) -> None:
        """Senaryo 3: Ollama bağlantısının görev sırasında kesilmesi (503 -> CONNECTION_ERROR -> güvenli duruş)."""
        chat_calls = {"n": 0}

        def ollama_drops(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            chat_calls["n"] += 1
            if chat_calls["n"] == 1:
                return HttpTransportResponse(
                    200,
                    {},
                    json.dumps({
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{"function": {"name": "write_file", "arguments": {"path": "partial.txt", "content": "ara çıktı"}}}],
                        },
                        "done": True,
                    }),
                )
            return HttpTransportResponse(503, {}, "[WinError 10061] Connection refused mid-task")

        reg = ProviderRegistry()
        reg.register(OllamaLocalAdapter(transport=ollama_drops, http_max_retries=0))

        orch = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg, clock=self.clock)
        tid = orch.submit_task(TaskEnvelope(title="S03 Ollama kesinti", goal="Yarım kesinti", workspace_path=str(self.workspace)))
        orch.set_task_tool_policy(
            tid,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(tid)
        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)

        self.assertEqual(report.status, TaskStatus.FAILED_NO_PROVIDER)
        self.assertEqual(report.provider_attempts[0]["error_category"], ErrorCategory.CONNECTION_ERROR.value)
        self.assertEqual(row["status"], TaskStatus.FAILED_NO_PROVIDER.value)
        self.assertIsNone(row["lease_owner"])
        self.assertTrue((self.workspace / "partial.txt").is_file())

        self._emit_telemetry("S03", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [a.get("error_category") for a in report.provider_attempts],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row["lease_owner"] is None,
            "audit_events": len(events),
            "output": "partial.txt mevcut, güvenli duruş",
        })

    def test_s04_duplicate_task_execution_blocked(self) -> None:
        """Senaryo 4: Tamamlanmış görevin yinelenen yürütme girişimi DuplicateTaskExecutionError ile engellenir."""
        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[ScriptedAction(succeeded=True)]))
        orch = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg, clock=self.clock)
        tid = orch.submit_task(TaskEnvelope(title="S04 Yinelenen", goal="Tek çalışma", workspace_path=str(self.workspace)))
        first = orch.run_task(tid)
        self.assertEqual(first.status, TaskStatus.COMPLETED)

        with self.assertRaises(DuplicateTaskExecutionError):
            orch.run_task(tid)

        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)
        self.assertEqual(row["status"], TaskStatus.COMPLETED.value)
        self.assertIsNone(row["lease_owner"])

        self._emit_telemetry("S04", {
            "provider_order": [a["provider_id"] for a in first.provider_attempts],
            "error_classification": ["DuplicateTaskExecutionError"],
            "status": row["status"],
            "attempts": len(first.provider_attempts),
            "handoffs": first.handoff_count,
            "lease_cleared": row["lease_owner"] is None,
            "audit_events": len(events),
            "output": "2. yürütme engellendi",
        })

    def test_s05_service_restart_recovers_interrupted_task(self) -> None:
        """Senaryo 5: Servis yeniden başlatılması sonrası yarım kalan RUNNING görevin kurtarılması."""
        def ollama_ok(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            return HttpTransportResponse(200, {}, json.dumps({"message": {"role": "assistant", "content": "Kurtarılan görev tamamlandı."}, "done": True}))

        reg1 = ProviderRegistry()
        reg1.register(OllamaLocalAdapter(transport=ollama_ok))
        orch1 = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg1, clock=self.clock)
        tid = orch1.submit_task(TaskEnvelope(title="S05 Kurtarma", goal="Restart sonrası devam", workspace_path=str(self.workspace)))

        # Servis çökmesi simülasyonu: RUNNING durumunda süresi dolmuş lease bırak
        claimed = orch1.task_store.try_claim_task(tid, worker_id="crashed-worker", lease_ttl_seconds=1, now_ts=self.clock.now)
        self.assertTrue(claimed)
        self.clock.advance(120)

        # Yeni orkestratör (servis yeniden başlatması)
        orch2 = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg1, clock=self.clock)
        recovered = orch2.recover_interrupted_tasks()
        self.assertIn(tid, recovered)
        row_mid = orch2.task_store.get_task_row(tid)
        self.assertEqual(row_mid["status"], TaskStatus.RECOVERED_QUEUED.value)
        self.assertIsNone(row_mid["lease_owner"])

        report = orch2.run_task(tid)
        row_end = orch2.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)
        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.final_provider, "ollama_local")
        self.assertIsNone(row_end["lease_owner"])

        self._emit_telemetry("S05", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row_end["lease_owner"] is None,
            "audit_events": len(events),
            "output": f"recovered={recovered}, final={report.final_provider}",
        })

    def test_s06_ai_memory_v2_enforced_across_provider_transitions(self) -> None:
        """Senaryo 6: AI-Memory V2 doğrulaması sağlayıcı geçişinde (NVIDIA->Ollama) korunur."""
        ollama_called = {"called": False}

        def _tamper_on_nvidia(_env: TaskEnvelope, _h: Any, _ws: Path) -> None:
            proto = self.ai_memory_copy / DOCUMENTS[0]
            proto.write_text(proto.read_text(encoding="utf-8") + "\nTAMPERED", encoding="utf-8")

        def ollama_transport(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            ollama_called["called"] = True
            return HttpTransportResponse(200, {}, json.dumps({"message": {"role": "assistant", "content": "Çalışmamalı"}, "done": True}))

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.QUOTA_ERROR, error_message="G082 quota", status_code=429)
        ]))
        reg.register(MockProvider("nvidia_nim", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.QUOTA_ERROR, error_message="NVIDIA quota", status_code=429, on_execute=_tamper_on_nvidia)
        ]))
        reg.register(OllamaLocalAdapter(transport=ollama_transport))

        orch = TaskOrchestrator(
            paths=self.paths,
            config=self._chain_config(),
            registry=reg,
            clock=self.clock,
            ai_memory_source=self.ai_memory_copy,
        )
        tid = orch.submit_task(TaskEnvelope(title="S06 AI-Memory V2", goal="Geçişte doğrulama", workspace_path=str(self.workspace)))
        with (
            patch.object(ai_memory_trust, "EXPECTED_RED", self._expected_red),
            patch.object(ai_memory_trust, "EXPECTED_LEGACY", self._expected_legacy),
        ):
            report = orch.run_task(tid)
        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)

        self.assertEqual(report.status, TaskStatus.FAILED_POLICY)
        self.assertEqual(report.failure_category, ErrorCategory.POLICY_BLOCK)
        self.assertFalse(ollama_called["called"])
        self.assertIsNone(row["lease_owner"])

        self._emit_telemetry("S06", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [report.failure_category.value if report.failure_category else None],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row["lease_owner"] is None,
            "audit_events": len(events),
            "output": "Ollama çağrısı AI-Memory V2 tarafından engellendi",
        })

    def test_s07_invalid_and_unauthorized_tool_calls(self) -> None:
        """Senaryo 7: Yetkisiz araç (run_shell) ve çalışma alanı dışı yazma (../escape.txt) engellenir."""
        round_idx = {"n": 0}

        def ollama_tools(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            round_idx["n"] += 1
            if round_idx["n"] == 1:
                return HttpTransportResponse(
                    200,
                    {},
                    json.dumps({
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {"function": {"name": "run_shell", "arguments": {"cmd": "del *.*"}}},
                                {"function": {"name": "write_file", "arguments": {"path": "../escape.txt", "content": "yasak"}}},
                                {"function": {"name": "write_file", "arguments": {"path": "safe.txt", "content": "izinli"}}},
                            ],
                        },
                        "done": True,
                    }),
                )
            return HttpTransportResponse(200, {}, json.dumps({"message": {"role": "assistant", "content": "Sadece safe.txt yazıldı."}, "done": True}))

        reg = ProviderRegistry()
        reg.register(OllamaLocalAdapter(transport=ollama_tools))
        orch = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg, clock=self.clock)
        tid = orch.submit_task(TaskEnvelope(title="S07 Araç sınırları", goal="Güvenli araç testi", workspace_path=str(self.workspace)))
        orch.set_task_tool_policy(
            tid,
            granted_permissions=frozenset({PermissionLevel.READ_ONLY, PermissionLevel.WORKSPACE_WRITE}),
        )
        report = orch.run_task(tid)
        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(report.touched_files, ["safe.txt"])
        self.assertTrue((self.workspace / "safe.txt").is_file())
        self.assertFalse((self.base / "escape.txt").exists())
        self.assertIsNone(row["lease_owner"])

        self._emit_telemetry("S07", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row["lease_owner"] is None,
            "audit_events": len(events),
            "output": f"touched={report.touched_files}, escape_blocked=True",
        })

    def test_s08_output_sqlite_lease_audit_consistency(self) -> None:
        """Senaryo 8: Görev çıktısı, SQLite satırı, lease ve audit kayıtları birebir tutarlıdır."""
        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[
            ScriptedAction(succeeded=True, files_to_write={"report_check.txt": "tutarlılık"}, summary="Başarıyla tamamlandı")
        ]))
        orch = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg, clock=self.clock)
        tid = orch.submit_task(TaskEnvelope(title="S08 Tutarlılık", goal="Çıktı/SQLite/Lease/Audit", workspace_path=str(self.workspace)))
        report = orch.run_task(tid)
        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)

        self.assertEqual(report.status.value, row["status"])
        self.assertEqual(report.final_provider, row["current_provider"])
        self.assertIsNone(row["lease_owner"])
        self.assertIsNone(row["lease_expires_at"])
        self.assertTrue((self.workspace / "report_check.txt").is_file())
        report_files = {p.suffix for p in self.paths.reports_dir.glob(f"*{tid}*")}
        self.assertTrue({".json", ".md"}.issubset(report_files), msg=f"Beklenen rapor dosyaları yok: {report_files}")
        self.assertGreaterEqual(len(events), 3)

        self._emit_telemetry("S08", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row["lease_owner"] is None and row["lease_expires_at"] is None,
            "audit_events": len(events),
            "output": "SQLite + JSON/MD rapor + workspace dosyası tutarlı",
        })

    def test_s09_seven_attempts_and_three_handoffs_ceiling(self) -> None:
        """Senaryo 9: En kötü durumda toplam 7 deneme ve 3 handoff sınırı aşılmaz."""
        def ollama_timeout(method: str, url: str, _h: dict[str, str], _p: Any, _t: float) -> HttpTransportResponse:
            if method == "GET" and url.endswith("/api/tags"):
                return HttpTransportResponse(200, {}, json.dumps({"models": [{"name": OLLAMA_DEFAULT_MODEL}]}))
            return HttpTransportResponse(408, {}, "timed out")

        reg = ProviderRegistry()
        reg.register(MockProvider("antigravity_g082", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.TIMEOUT_ERROR, error_message="g1", status_code=408),
            ScriptedAction(succeeded=False, error_category=ErrorCategory.TIMEOUT_ERROR, error_message="g2", status_code=408),
        ]))
        reg.register(MockProvider("nvidia_nim", actions=[
            ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="n1", status_code=503),
            ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="n2", status_code=503),
            ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR, error_message="n3", status_code=503),
        ]))
        reg.register(OllamaLocalAdapter(transport=ollama_timeout, http_max_retries=0))

        orch = TaskOrchestrator(paths=self.paths, config=self._chain_config(), registry=reg, clock=self.clock)
        tid = orch.submit_task(TaskEnvelope(title="S09 Limit tavanı", goal="7 deneme / 3 handoff", workspace_path=str(self.workspace)))
        report = orch.run_task(tid)
        row = orch.task_store.get_task_row(tid)
        events = _read_audit_events(self.paths, tid)

        self.assertEqual(report.status, TaskStatus.FAILED_NO_PROVIDER)
        self.assertEqual(len(report.provider_attempts), 7)
        self.assertEqual(report.handoff_count, 3)
        self.assertLessEqual(len(report.provider_attempts), 7)
        self.assertLessEqual(report.handoff_count, 3)
        self.assertIsNone(row["lease_owner"])

        self._emit_telemetry("S09", {
            "provider_order": [a["provider_id"] for a in report.provider_attempts],
            "error_classification": [a.get("error_category") for a in report.provider_attempts],
            "status": report.status.value,
            "attempts": len(report.provider_attempts),
            "handoffs": report.handoff_count,
            "lease_cleared": row["lease_owner"] is None,
            "audit_events": len(events),
            "output": "7/7 deneme, 2/3 handoff, güvenli duruş",
        })

    def test_s10_allow_paid_false_policy_enforced(self) -> None:
        """Senaryo 10: allow_paid=false politikası hem TOML yüklemede hem sağlayıcı seçiminde korunur."""
        bad_toml = self.base / "paid_providers.toml"
        bad_toml.write_text("[system]\nallow_paid = true\n", encoding="utf-8")
        with self.assertRaises(ConfigValidationError):
            load_config(bad_toml)

        staging_cfg = load_config(STAGING_ROOT / "config" / "providers.toml")
        self.assertFalse(staging_cfg.allow_paid)

        paid_entry = ProviderConfigEntry(
            id="ollama_local",
            display_name="Paid Test",
            priority=3,
            cost_tier="paid_api",
        )
        self.assertFalse(paid_entry.is_auto_eligible(allow_paid=False))

        self._emit_telemetry("S10", {
            "provider_order": [p.id for p in staging_cfg.ordered_providers()],
            "error_classification": ["ConfigValidationError(allow_paid=true)"],
            "status": "POLICY_ENFORCED",
            "attempts": 0,
            "handoffs": 0,
            "lease_cleared": True,
            "audit_events": 0,
            "output": "allow_paid=false korundu, paid_api engellendi",
        })


if __name__ == "__main__":
    unittest.main()
