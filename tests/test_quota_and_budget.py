"""Faz 5.3+ kota kanıtı, ortak deneme bütçesi ve atomik kurtarma testleri."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

from duru.governance.audit import AuditLogger
from duru.core.budget import AttemptBudget, AttemptKind
from duru.core.config import ProviderConfigEntry, SystemConfig
from duru.core.errors import BudgetExhaustedError, ErrorCategory, LeaseLostError
from duru.data.handoff import build_handoff_packet
from duru.core.models import DuruPaths, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.operations.quota import (
    EvidenceScope,
    EvidenceStatus,
    evaluate_quota_state,
    parse_agy_usage_json,
    record_quota_snapshot,
    record_rate_limit_error_evidence,
    sanitize_account_profile_id,
)
from duru.data.task_store import DatabaseHandle, TaskStore
from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult
from duru.providers.nvidia_nim import HttpTransportResponse, NvidiaNimAdapter
from duru.providers.ollama_local import OllamaLocalAdapter
from duru.providers.registry import ProviderRegistry


class _FailingHealthAdapter(ProviderAdapter):
    provider_id = "antigravity_g082"
    display_name = "Unhealthy G082"

    def __init__(self) -> None:
        self.health_calls = 0

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(cost_tier="free_tier")

    def health_check(self) -> bool:
        self.health_calls += 1
        return False

    def execute(self, envelope, handoff, workspace_dir) -> ProviderExecutionResult:
        raise AssertionError("Sağlık kontrolünden geçemeyen adaptör çalıştırılmamalı.")


class _AlwaysOkAdapter(ProviderAdapter):
    provider_id = "nvidia_nim"
    display_name = "OK NVIDIA"

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(cost_tier="free_tier")

    def health_check(self) -> bool:
        return True

    def execute(self, envelope, handoff, workspace_dir) -> ProviderExecutionResult:
        (workspace_dir / "out.txt").write_text("ok", encoding="utf-8")
        return ProviderExecutionResult(
            succeeded=True,
            summary="tamamlandi",
            touched_files=["out.txt"],
        )


def _make_rc1_config(providers: tuple[ProviderConfigEntry, ...]) -> SystemConfig:
    return SystemConfig(
        dashboard_host="127.0.0.1",
        dashboard_port=8765,
        mcp_host="127.0.0.1",
        mcp_port=8766,
        allow_paid=False,
        auth_error_policy="safe_halt",
        max_total_attempts_per_task=7,
        max_handoffs_per_task=3,
        lease_ttl_seconds=120,
        protected_paths=(),
        providers=providers,
    )


class Phase53PlusQuotaAndBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "ws"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.paths = DuruPaths(self.root / "data")
        self.paths.ensure_dirs()
        self.now = 1_700_000_000.0

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_no_double_count_and_tool_round_model_request_accounting(self) -> None:
        """execute() + ilk HTTP 1 deneme, yerel write_file 0 deneme, araç sonrası model çağrısı 1 deneme (toplam 2)."""
        calls: list[dict] = []

        def fake_transport(method, url, headers, payload, timeout):
            calls.append(payload or {})
            if len(calls) == 1:
                body = {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "write_file",
                                            "arguments": json.dumps(
                                                {"path": "hello.txt", "content": "merhaba"}
                                            ),
                                        },
                                    }
                                ],
                            }
                        }
                    ]
                }
                return HttpTransportResponse(200, {}, json.dumps(body))
            body = {
                "choices": [
                    {"message": {"role": "assistant", "content": "Dosya yazildi."}}
                ]
            }
            return HttpTransportResponse(200, {}, json.dumps(body))

        adapter = NvidiaNimAdapter(
            api_key_provider=lambda: "test-key",
            transport=fake_transport,
            http_max_retries=2,
            max_tool_rounds=5,
            sleep_fn=lambda _: None,
        )
        cfg = _make_rc1_config(
            (
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="NVIDIA API",
                    priority=1,
                    enabled=True,
                    manual_only=False,
                    tos_verified=True,
                    cost_tier="free_tier",
                    max_retries=2,
                    backoff_seconds=0.0,
                    cooldown_seconds=60,
                ),
            )
        )
        reg = ProviderRegistry()
        reg.register(adapter)
        orch = TaskOrchestrator(
            paths=self.paths, config=cfg, registry=reg, clock=lambda: self.now
        )
        env = TaskEnvelope(
            task_id="task-tool-budget",
            title="Tool Budget Test",
            goal="hello.txt yaz",
            workspace_path=str(self.workspace),
        )
        orch.submit_task(env)
        report = orch.run_task(env.task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        row = orch.task_store.get_task_row(env.task_id)
        self.assertIsNotNone(row)
        self.assertEqual(int(row["attempt_count"]), 2)
        events = orch.task_store.task_events(env.task_id, "attempt_reserved")
        kinds = [json.loads(e["payload_json"])["attempt_kind"] for e in events]
        self.assertEqual(kinds, ["model_request", "tool_round_model_request"])

    def test_02_shared_7_attempt_cap_across_http_retries_and_model_fallback(self) -> None:
        """HTTP retry + model fallback + orkestratör tekrarları toplamda 7 denemeyi asla aşamaz."""
        transport_calls = 0

        def always_503(method, url, headers, payload, timeout):
            nonlocal transport_calls
            transport_calls += 1
            return HttpTransportResponse(503, {}, "temporarily unavailable")

        adapter = NvidiaNimAdapter(
            api_key_provider=lambda: "test-key",
            transport=always_503,
            http_max_retries=5,
            max_tool_rounds=5,
            sleep_fn=lambda _: None,
        )
        cfg = _make_rc1_config(
            (
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="NVIDIA API",
                    priority=1,
                    enabled=True,
                    manual_only=False,
                    tos_verified=True,
                    cost_tier="free_tier",
                    max_retries=5,
                    backoff_seconds=0.0,
                    cooldown_seconds=60,
                ),
            )
        )
        reg = ProviderRegistry()
        reg.register(adapter)
        orch = TaskOrchestrator(
            paths=self.paths, config=cfg, registry=reg, clock=lambda: self.now
        )
        env = TaskEnvelope(
            task_id="task-cap-7",
            title="Cap 7 Test",
            goal="503 cap",
            workspace_path=str(self.workspace),
        )
        orch.submit_task(env)
        report = orch.run_task(env.task_id)

        self.assertEqual(report.status, TaskStatus.FAILED_EXHAUSTED)
        self.assertEqual(transport_calls, 7)
        row = orch.task_store.get_task_row(env.task_id)
        self.assertEqual(int(row["attempt_count"]), 7)

    def test_03_health_check_attempt_separated_and_not_repeated(self) -> None:
        """Başarısız health_check ortak bütçeden 1 düşer, tekrarlanmaz ve ayrı raporlanır."""
        bad = _FailingHealthAdapter()
        good = _AlwaysOkAdapter()
        cfg = _make_rc1_config(
            (
                ProviderConfigEntry(
                    id="antigravity_g082",
                    display_name="Bad G082",
                    priority=1,
                    enabled=True,
                    manual_only=False,
                    tos_verified=True,
                    cost_tier="subscription",
                    max_retries=2,
                    backoff_seconds=0.0,
                    cooldown_seconds=60,
                ),
                ProviderConfigEntry(
                    id="nvidia_nim",
                    display_name="Good NVIDIA",
                    priority=2,
                    enabled=True,
                    manual_only=False,
                    tos_verified=True,
                    cost_tier="free_tier",
                    max_retries=1,
                    backoff_seconds=0.0,
                    cooldown_seconds=60,
                ),
            )
        )
        reg = ProviderRegistry()
        reg.register(bad)
        reg.register(good)
        orch = TaskOrchestrator(
            paths=self.paths, config=cfg, registry=reg, clock=lambda: self.now
        )
        env = TaskEnvelope(
            task_id="task-hc-sep",
            title="Health Check Separation",
            goal="out.txt yaz",
            workspace_path=str(self.workspace),
        )
        orch.submit_task(env)
        report = orch.run_task(env.task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(bad.health_calls, 1)
        events = orch.task_store.task_events(env.task_id, "attempt_reserved")
        kinds = [json.loads(e["payload_json"])["attempt_kind"] for e in events]
        self.assertEqual(kinds, ["health_check_attempt", "model_request"])
        hc_entries = [a for a in report.provider_attempts if a.get("outcome") == "health_check_failed"]
        self.assertEqual(len(hc_entries), 1)
        row = orch.task_store.get_task_row(env.task_id)
        self.assertEqual(int(row["attempt_count"]), 2)  # 1 health_check_attempt + 1 model_request

    def test_04_recover_interrupted_respects_3_handoff_and_7_attempt_caps(self) -> None:
        """handoff_count=3 veya attempt_count=7 iken kurtarma 4. handoff üretmeden FAILED_EXHAUSTED yapmalı."""
        cfg = _make_rc1_config(())
        orch = TaskOrchestrator(
            paths=self.paths, config=cfg, registry=ProviderRegistry(), clock=lambda: self.now
        )
        env = TaskEnvelope(
            task_id="task-rec-cap",
            title="Recovery Cap",
            goal="test",
            workspace_path=str(self.workspace),
        )
        orch.submit_task(env)
        orch.task_store.try_claim_task(
            env.task_id, worker_id="dead-worker", lease_ttl_seconds=10, now_ts=self.now - 100
        )
        orch.task_store.update_progress(
            env.task_id, status=TaskStatus.RUNNING, handoff_count=3, attempt_count=4
        )

        recovered = orch.recover_interrupted_tasks(dead_worker_ids={"dead-worker"})
        self.assertEqual(recovered, [])
        row = orch.task_store.get_task_row(env.task_id)
        self.assertEqual(row["status"], TaskStatus.FAILED_EXHAUSTED.value)
        self.assertEqual(int(row["handoff_count"]), 3)

        # İkinci çağrı idempotent olmalı
        self.assertEqual(orch.recover_interrupted_tasks(dead_worker_ids={"dead-worker"}), [])

    def test_05_pre_flight_reserve_lease_loss_and_crash_safety(self) -> None:
        """Lease kaybeden işçi LeaseLostError alır; rezerve edilen deneme çökme sonrası geri alınmaz."""
        db = DatabaseHandle(self.paths.db_path)
        store = TaskStore(self.paths, db)
        env = TaskEnvelope(
            task_id="task-lease-atom",
            title="Lease Atomic",
            goal="test",
            workspace_path=str(self.workspace),
        )
        store.enqueue(env)
        store.try_claim_task(env.task_id, worker_id="w1", lease_ttl_seconds=60, now_ts=self.now)

        budget = AttemptBudget(
            task_store=store,
            task_id=env.task_id,
            worker_id="w1",
            max_attempts=7,
            clock=lambda: self.now,
        )
        self.assertEqual(budget.reserve(AttemptKind.MODEL_REQUEST, provider_id="nvidia_nim"), 1)
        # Süreç gönderim öncesi çökse bile SQLite'ta 1 olarak kalır
        self.assertEqual(int(store.get_task_row(env.task_id)["attempt_count"]), 1)

        # Lease süresi dolduktan sonra eski işçi rezervasyon yapamaz
        stale_budget = AttemptBudget(
            task_store=store,
            task_id=env.task_id,
            worker_id="w1",
            max_attempts=7,
            clock=lambda: self.now + 120.0,
        )
        with self.assertRaises(LeaseLostError):
            stale_budget.reserve(AttemptKind.MODEL_REQUEST, provider_id="nvidia_nim")

    def test_06_quota_evidence_privacy_unknown_scope_and_conflicting_preservation(self) -> None:
        """Hesap gizliliği, belirsiz kapsam koruması ve CONFLICTING kanıtların birbirini ezmemesi."""
        self.assertEqual(sanitize_account_profile_id("user@example.com"), "default")
        self.assertEqual(sanitize_account_profile_id("nvapi-secret123"), "default")
        self.assertEqual(sanitize_account_profile_id("G082 Pro"), "g082_pro")

        db = DatabaseHandle(self.paths.db_path)
        store = TaskStore(self.paths, db)
        audit = AuditLogger(self.paths.audit_log_path)

        agy_json = json.dumps(
            {
                "status": "SUCCESS",
                "command": {
                    "name": "usage",
                    "data": {
                        "groups": [
                            {
                                "name": "Gemini Models",
                                "buckets": [
                                    {
                                        "id": "gemini-5h",
                                        "window": "5h",
                                        "remaining_fraction": 0.92,
                                        "reset_time": "2026-12-10T00:05:49Z",
                                    }
                                ],
                            },
                            {
                                "name": "Claude and GPT models",
                                "buckets": [
                                    {
                                        "id": "3p-5h",
                                        "window": "5h",
                                        "remaining_fraction": 1.0,
                                    }
                                ],
                            },
                        ]
                    },
                },
            }
        )
        snaps = parse_agy_usage_json(
            agy_json,
            provider_id="antigravity_g082",
            account_profile_id="G082 Pro",
            observed_at=self.now,
        )
        self.assertEqual(len(snaps), 2)
        for snap in snaps:
            record_quota_snapshot(store, snap, audit=audit)

        # Kapsamı belirsiz 429 diğer havuzları sıfırlamamalı
        unk = record_rate_limit_error_evidence(
            store,
            provider_id="antigravity_g082",
            account_profile_id="g082_pro",
            quota_group=None,
            bucket_id=None,
            observed_at=self.now + 10,
            error_message="429 rate limit",
            audit=audit,
        )
        self.assertEqual(unk.status, EvidenceStatus.UNKNOWN)
        claude_state = evaluate_quota_state(
            store,
            provider_id="antigravity_g082",
            account_profile_id="g082_pro",
            quota_group="Claude and GPT models",
            bucket_id="3p-5h",
            now_ts=self.now + 15,
        )
        self.assertEqual(claude_state.status, EvidenceStatus.FRESH)
        self.assertEqual(claude_state.effective_remaining_fraction, 1.0)

        # Aynı kovada çelişkili error_evidence geldiğinde her iki kaynak korunmalı ve CONFLICTING olmalı
        conflict = record_rate_limit_error_evidence(
            store,
            provider_id="antigravity_g082",
            account_profile_id="g082_pro",
            quota_group="Gemini Models",
            bucket_id="gemini-5h",
            observed_at=self.now + 20,
            error_message="RESOURCE_EXHAUSTED",
            audit=audit,
        )
        self.assertEqual(conflict.status, EvidenceStatus.CONFLICTING)
        self.assertEqual(len(conflict.snapshots), 2)
        self.assertEqual(set(conflict.conflicting_sources), {"agy_usage_json", "error_evidence"})

        # TTL aşımında STALE olmalı
        stale = evaluate_quota_state(
            store,
            provider_id="antigravity_g082",
            account_profile_id="g082_pro",
            quota_group="Gemini Models",
            bucket_id="gemini-5h",
            now_ts=self.now + 1000,
        )
        self.assertEqual(stale.status, EvidenceStatus.STALE)

    def test_07_ollama_budget_no_double_count_tool_rounds_and_7_cap(self) -> None:
        """OllamaLocalAdapter: ilk /api/chat 1, yerel write_file 0, araç sonrası /api/chat 1 (toplam 2) ve 7 tavanı."""
        chat_calls = 0

        def fake_ollama_transport(method, url, headers, payload, timeout):
            nonlocal chat_calls
            if url.endswith("/api/tags"):
                return HttpTransportResponse(
                    200, {}, json.dumps({"models": [{"name": "qwen3:4b-instruct-2507-q4_K_M"}]})
                )
            chat_calls += 1
            if chat_calls == 1:
                body = {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "write_file",
                                    "arguments": {"path": "ollama_out.txt", "content": "yerel ok"},
                                }
                            }
                        ],
                    }
                }
                return HttpTransportResponse(200, {}, json.dumps(body))
            return HttpTransportResponse(
                200, {}, json.dumps({"message": {"role": "assistant", "content": "Tamamlandi."}})
            )

        ollama = OllamaLocalAdapter(
            transport=fake_ollama_transport,
            http_max_retries=2,
            max_tool_rounds=5,
            sleep_fn=lambda _: None,
        )
        cfg = _make_rc1_config(
            (
                ProviderConfigEntry(
                    id="ollama_local",
                    display_name="Ollama Yerel",
                    priority=3,
                    enabled=True,
                    manual_only=False,
                    tos_verified=True,
                    cost_tier="free_tier",
                    max_retries=1,
                    backoff_seconds=0.0,
                    cooldown_seconds=60,
                ),
            )
        )
        reg = ProviderRegistry()
        reg.register(ollama)
        orch = TaskOrchestrator(
            paths=self.paths, config=cfg, registry=reg, clock=lambda: self.now
        )
        env = TaskEnvelope(
            task_id="task-ollama-budget",
            title="Ollama Budget",
            goal="ollama_out.txt yaz",
            workspace_path=str(self.workspace),
        )
        orch.submit_task(env)
        report = orch.run_task(env.task_id)

        self.assertEqual(report.status, TaskStatus.COMPLETED)
        self.assertEqual(chat_calls, 2)
        row = orch.task_store.get_task_row(env.task_id)
        self.assertEqual(int(row["attempt_count"]), 2)
        events = orch.task_store.task_events(env.task_id, "attempt_reserved")
        kinds = [json.loads(e["payload_json"])["attempt_kind"] for e in events]
        self.assertEqual(kinds, ["model_request", "tool_round_model_request"])

    def test_08_multithread_competing_workers_reserve_and_recover_atomicity(self) -> None:
        """Çok iş parçacıklı yarışan işçiler 7 deneme ve 3 handoff sınırını asla aşamaz."""
        db = DatabaseHandle(self.paths.db_path)
        store = TaskStore(self.paths, db)

        # 1) 12 yarışan iş parçacığı -> tam 7 rezervasyon, 5 BudgetExhaustedError
        env1 = TaskEnvelope(
            task_id="task-race-reserve",
            title="Race Reserve",
            goal="test",
            workspace_path=str(self.workspace),
        )
        store.enqueue(env1)
        store.try_claim_task(env1.task_id, worker_id="w1", lease_ttl_seconds=120, now_ts=self.now)

        ok_nums: list[int] = []
        exhausted_count = 0
        lock = threading.Lock()

        def _reserve_worker() -> None:
            nonlocal exhausted_count
            try:
                num = store.reserve_attempt(
                    env1.task_id,
                    worker_id="w1",
                    max_total_attempts=7,
                    now_ts=self.now + 1.0,
                    kind=AttemptKind.MODEL_REQUEST.value,
                    provider_id="ollama_local",
                )
                with lock:
                    ok_nums.append(num)
            except BudgetExhaustedError:
                with lock:
                    exhausted_count += 1

        threads = [threading.Thread(target=_reserve_worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(sorted(ok_nums), [1, 2, 3, 4, 5, 6, 7])
        self.assertEqual(exhausted_count, 5)
        self.assertEqual(int(store.get_task_row(env1.task_id)["attempt_count"]), 7)

        # 2) 6 yarışan kurtarma işçisi -> yalnızca 1 'recovered', 5 'skipped', handoff_count=1
        env2 = TaskEnvelope(
            task_id="task-race-recover",
            title="Race Recover",
            goal="test",
            workspace_path=str(self.workspace),
        )
        store.enqueue(env2)
        store.try_claim_task(env2.task_id, worker_id="dead-w", lease_ttl_seconds=10, now_ts=self.now - 100)

        outcomes: list[str] = []

        def _recover_worker() -> None:
            out, _, _ = store.recover_interrupted_task_atomic(
                env2.task_id,
                now_ts=self.now,
                dead_worker_ids={"dead-w"},
                max_handoffs=3,
                max_total_attempts=7,
                packet_builder=lambda item, ver: build_handoff_packet(
                    envelope=env2,
                    handoff_version=ver,
                    previous_provider="ollama_local",
                    failure_category=ErrorCategory.RUNTIME_ERROR,
                    failure_reason="crash",
                    completed_steps=[],
                    remaining_steps=[],
                    checkpoint=None,
                    workspace_dir=self.workspace,
                    project_memory_snapshot={},
                    last_output_summary="",
                ),
            )
            with lock:
                outcomes.append(out)

        rec_threads = [threading.Thread(target=_recover_worker) for _ in range(6)]
        for t in rec_threads:
            t.start()
        for t in rec_threads:
            t.join()

        self.assertEqual(outcomes.count("recovered"), 1)
        self.assertEqual(outcomes.count("skipped"), 5)
        self.assertEqual(int(store.get_task_row(env2.task_id)["handoff_count"]), 1)

    def test_09_production_6_4_profile_enforced_dynamically(self) -> None:
        """Üretim 6/4 yapılandırma profili dinamik olarak 6 deneme sınırını zorlar."""
        calls = 0

        def always_503(method, url, headers, payload, timeout):
            nonlocal calls
            if url.endswith("/api/tags"):
                return HttpTransportResponse(
                    200, {}, json.dumps({"models": [{"name": "qwen3:4b-instruct-2507-q4_K_M"}]})
                )
            calls += 1
            return HttpTransportResponse(503, {}, "unavailable")

        ollama = OllamaLocalAdapter(
            transport=always_503, http_max_retries=6, max_tool_rounds=5, sleep_fn=lambda _: None
        )
        prod_cfg = SystemConfig(
            dashboard_host="127.0.0.1",
            dashboard_port=8765,
            mcp_host="127.0.0.1",
            mcp_port=8766,
            allow_paid=False,
            auth_error_policy="safe_halt",
            max_total_attempts_per_task=6,
            max_handoffs_per_task=4,
            lease_ttl_seconds=120,
            protected_paths=(),
            providers=(
                ProviderConfigEntry(
                    id="ollama_local",
                    display_name="Ollama Yerel",
                    priority=3,
                    enabled=True,
                    manual_only=False,
                    tos_verified=True,
                    cost_tier="free_tier",
                    max_retries=5,
                    backoff_seconds=0.0,
                    cooldown_seconds=60,
                ),
            ),
        )
        reg = ProviderRegistry()
        reg.register(ollama)
        orch = TaskOrchestrator(
            paths=self.paths, config=prod_cfg, registry=reg, clock=lambda: self.now
        )
        env = TaskEnvelope(
            task_id="task-prod-6-4",
            title="Prod 6/4 Cap",
            goal="test",
            workspace_path=str(self.workspace),
        )
        orch.submit_task(env)
        report = orch.run_task(env.task_id)

        self.assertEqual(report.status, TaskStatus.FAILED_EXHAUSTED)
        self.assertEqual(calls, 6)
        self.assertEqual(int(orch.task_store.get_task_row(env.task_id)["attempt_count"]), 6)


if __name__ == "__main__":
    unittest.main()
