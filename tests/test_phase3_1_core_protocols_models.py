"""Faz 3.1 — Core Protocols & Data Models birim ve sınır testleri."""

from __future__ import annotations

import ast
import collections
import json
import sys
import tempfile
import threading
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import Any, get_type_hints

from duru.core.budget import AttemptBudget, AttemptKind
from duru.core.models import (
    ALLOWED_PERMISSIONS,
    MAX_TASK_ATTEMPTS_CAP,
    AgentSpec,
    ExperienceRecord,
    PermissionLevel,
    SkillManifest,
    TaskProfile,
    ToolSpec,
    validate_permission,
)
from duru.core.protocols import (
    AgentRunnerProtocol,
    AttemptBudgetStore,
    CircuitBreaker,
    ExperienceStoreProtocol,
    KnowledgeIndexProtocol,
    MemoryStoreProtocol,
    MetricsCollectorProtocol,
    ProcessRunner,
    QuotaTracker,
    RateLimiter,
    Redactor,
    SkillRegistryProtocol,
    SkillValidatorProtocol,
    ToolExecutor,
    ToolRegistryProtocol,
    get_factory,
    register_factory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DURU = REPO_ROOT / "src" / "duru"


class _DummyMemoryStore:
    def put(self, layer: str, key: str, payload: dict[str, Any], tags: tuple[str, ...] = ()) -> None: ...
    def query(self, layer: str, text: str, limit: int = 10) -> list[dict[str, Any]]: return []
    def get_context(self, workspace_key: str, budget: int) -> dict[str, Any]: return {}


class _DummyKnowledgeIndex:
    def index_document(self, doc_id: str, title: str, content: str, source_meta: dict[str, Any]) -> None: ...
    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]: return []
    def get_citations(self, doc_id: str) -> list[dict[str, Any]]: return []


class _DummySkillRegistry:
    def list_approved(self) -> list[SkillManifest]: return []
    def get_skill(self, name: str, version: str | None = None) -> SkillManifest | None: return None
    def resolve_for_task(self, task_type: str) -> list[SkillManifest]: return []


class _DummySkillValidator:
    def verify_digest(self, manifest: SkillManifest) -> bool: return True
    def check_permissions(self, manifest: SkillManifest, policy: dict[str, Any]) -> bool: return True
    def is_quarantined(self, skill_id: str) -> bool: return False


class _DummyAgentRunner:
    def run(self, agent_spec: AgentSpec, task_envelope: Any, budget: Any, tools: Any) -> dict[str, Any]: return {}


class _DummyToolRegistry:
    def register(self, tool_spec: ToolSpec) -> None: ...
    def list_for_permissions(self, level: str) -> list[ToolSpec]: return []
    def invoke(self, name: str, args: dict[str, Any], caller_policy: dict[str, Any]) -> dict[str, Any]: return {}


class _DummyExperienceStore:
    def record_experience(self, record: ExperienceRecord) -> None: ...
    def find_similar(self, task_type: str, error_category: str | None = None, limit: int = 5) -> list[ExperienceRecord]: return []


class _DummyMetricsCollector:
    def record_latency(self, provider_id: str, ttft_ms: float, total_ms: float) -> None: ...
    def summarize(self, window_hours: int = 24) -> dict[str, Any]: return {}


class _FakeBudgetStore:
    def __init__(self) -> None:
        self.used = 0

    def reserve_attempt(
        self,
        task_id: str,
        *,
        worker_id: str,
        max_total_attempts: int,
        now_ts: float,
        kind: str,
        provider_id: str | None = None,
        detail: str = "",
    ) -> int:
        if self.used >= max_total_attempts:
            raise RuntimeError("budget exhausted")
        self.used += 1
        return self.used


class TestPhase31CoreProtocolsAndModels(unittest.TestCase):
    def test_python_version_compatibility(self) -> None:
        self.assertGreaterEqual(sys.version_info[:2], (3, 11))

    def test_existing_and_v2_protocols_runtime_checkable(self) -> None:
        for proto in (
            Redactor, QuotaTracker, RateLimiter, CircuitBreaker,
            ProcessRunner, AttemptBudgetStore, ToolExecutor,
        ):
            self.assertTrue(getattr(proto, "_is_runtime_protocol", False))

        self.assertIsInstance(_DummyMemoryStore(), MemoryStoreProtocol)
        self.assertIsInstance(_DummyKnowledgeIndex(), KnowledgeIndexProtocol)
        self.assertIsInstance(_DummySkillRegistry(), SkillRegistryProtocol)
        self.assertIsInstance(_DummySkillValidator(), SkillValidatorProtocol)
        self.assertIsInstance(_DummyAgentRunner(), AgentRunnerProtocol)
        self.assertIsInstance(_DummyToolRegistry(), ToolRegistryProtocol)
        self.assertIsInstance(_DummyExperienceStore(), ExperienceStoreProtocol)
        self.assertIsInstance(_DummyMetricsCollector(), MetricsCollectorProtocol)

    def test_central_permission_standard_deny_by_default(self) -> None:
        self.assertEqual(
            ALLOWED_PERMISSIONS,
            frozenset({"read_only", "workspace_write", "subprocess_bounded", "network_readonly"}),
        )
        for perm in PermissionLevel:
            self.assertEqual(validate_permission(perm.value), perm)
        for bad in ("", "admin", "exec", "network", "write", "subprocess", "network_forbidden", "all"):
            with self.assertRaises(ValueError):
                validate_permission(bad)

    def test_dataclasses_validation_and_json_serialization(self) -> None:
        profile = TaskProfile(task_type="coding", risk_level="low", context_budget=4096)
        self.assertEqual(json.loads(json.dumps(profile.to_dict()))["task_type"], "coding")

        skill = SkillManifest(
            name="code-review",
            version="1.0.0",
            sha256="a" * 64,
            permissions=(PermissionLevel.READ_ONLY,),
            allowed_tools=("read_file",),
            approval_status="quarantined",
        )
        self.assertEqual(skill.to_dict()["permissions"], ["read_only"])

        agent = AgentSpec(
            agent_id="researcher-1",
            role="researcher",
            read_only=True,
            allowed_tools=("search_docs",),
            max_attempts_share=3,
        )
        self.assertEqual(agent.to_dict()["max_attempts_share"], 3)

        tool = ToolSpec(
            name="read_file",
            permission_level=PermissionLevel.READ_ONLY,
            requires_approval=False,
        )
        self.assertEqual(tool.to_dict()["permission_level"], "read_only")

        exp = ExperienceRecord(
            experience_id="exp-1",
            task_id="task-1",
            error_category="TIMEOUT_ERROR",
            root_cause="slow response",
            lesson="retry with fallback",
            verified_by_human=False,
        )
        self.assertFalse(exp.verified_by_human)
        self.assertEqual(json.loads(json.dumps(exp.to_dict()))["experience_id"], "exp-1")

    def test_invalid_dataclass_values_rejected(self) -> None:
        with self.assertRaises(ValueError):
            TaskProfile(task_type="", risk_level="low", context_budget=100)
        for bad_budget in (0, -1, 1.5, True, False, "2048"):
            with self.assertRaises((ValueError, TypeError)):
                TaskProfile(task_type="coding", risk_level="low", context_budget=bad_budget)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            SkillManifest(name="s", version="1.0.0", sha256="short", permissions=(PermissionLevel.READ_ONLY,))
        with self.assertRaises(ValueError):
            SkillManifest(name="s", version="1.0.0", sha256="a" * 64, permissions=("invalid_perm",))  # type: ignore[arg-type]
        for bad_share in (0, -1, 8, MAX_TASK_ATTEMPTS_CAP + 1, 1.5, True, False, "3"):
            with self.assertRaises((ValueError, TypeError)):
                AgentSpec(agent_id="a1", role="coder", read_only=True, max_attempts_share=bad_share)  # type: ignore[arg-type]
        # Valid boundary values
        self.assertEqual(TaskProfile(task_type="coding", context_budget=1).context_budget, 1)
        self.assertEqual(AgentSpec(agent_id="a1", role="coder", max_attempts_share=1).max_attempts_share, 1)
        self.assertEqual(AgentSpec(agent_id="a2", role="coder", max_attempts_share=7).max_attempts_share, 7)
        with self.assertRaises(ValueError):
            ToolSpec(name="t1", permission_level="exec")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ExperienceRecord(experience_id="", task_id="t", error_category="E", root_cause="r", lesson="l")

    def test_no_mutable_defaults_and_deep_immutability(self) -> None:
        raw_schema: dict[str, Any] = {"type": "object", "nested": {"items": [1, 2, {"k": "v"}]}}
        a1 = AgentSpec(agent_id="a1", role="researcher", output_schema=raw_schema)
        a2 = AgentSpec(agent_id="a2", role="researcher")

        # Mutating caller's dict/list must NOT affect AgentSpec
        raw_schema["type"] = "mutated"
        raw_schema["nested"]["items"].append(999)
        self.assertEqual(a1.output_schema["type"], "object")
        self.assertEqual(len(a1.output_schema["nested"]["items"]), 3)

        # Nested mappings/sequences must be immutable
        self.assertIsInstance(a1.output_schema, Mapping)
        with self.assertRaises(TypeError):
            a1.output_schema["x"] = 1  # type: ignore[index]
        with self.assertRaises(TypeError):
            a1.output_schema["nested"]["k"] = "bad"  # type: ignore[index]
        self.assertIsInstance(a1.output_schema["nested"]["items"], tuple)
        self.assertEqual(dict(a2.output_schema), {})

        # JSON serialization still works
        dumped = json.loads(json.dumps(a1.to_dict()))
        self.assertEqual(dumped["output_schema"]["nested"]["items"][2]["k"], "v")

    def test_v2_protocol_explicit_type_annotations(self) -> None:
        ns = {
            "SkillManifest": SkillManifest,
            "AgentSpec": AgentSpec,
            "ToolSpec": ToolSpec,
            "ExperienceRecord": ExperienceRecord,
            "Any": Any,
        }
        self.assertEqual(get_type_hints(SkillRegistryProtocol.list_approved, localns=ns)["return"], list[SkillManifest])
        self.assertEqual(get_type_hints(SkillValidatorProtocol.verify_digest, localns=ns)["manifest"], SkillManifest)
        self.assertEqual(get_type_hints(AgentRunnerProtocol.run, localns=ns)["agent_spec"], AgentSpec)
        self.assertEqual(get_type_hints(ToolRegistryProtocol.register, localns=ns)["tool_spec"], ToolSpec)
        self.assertEqual(get_type_hints(ExperienceStoreProtocol.record_experience, localns=ns)["record"], ExperienceRecord)

    def test_shared_attempt_budget_contract_and_agent_shares(self) -> None:
        store = _FakeBudgetStore()
        self.assertIsInstance(store, AttemptBudgetStore)
        budget = AttemptBudget(
            task_store=store,
            task_id="task-shared",
            worker_id="coord",
            max_attempts=MAX_TASK_ATTEMPTS_CAP,
            clock=lambda: 1000.0,
        )
        a1 = AgentSpec(agent_id="w1", role="researcher", read_only=True, max_attempts_share=3)
        a2 = AgentSpec(agent_id="w2", role="verifier", read_only=True, max_attempts_share=5)

        # Agent 1 uses full share (3)
        for _ in range(3):
            budget.reserve_for_agent(a1, AttemptKind.MODEL_REQUEST, provider_id="ollama_local")
        self.assertEqual(budget.agent_used("w1"), 3)
        # 1 more for Agent 1 must be rejected without incrementing budget
        with self.assertRaises(ValueError):
            budget.reserve_for_agent(a1, AttemptKind.MODEL_REQUEST, provider_id="ollama_local")
        self.assertEqual(budget.used, 3)
        self.assertEqual(budget.agent_used("w1"), 3)

        # Agent 2 uses remaining 4 (out of 7 total) -> hits global cap 7 before its share 5
        for _ in range(4):
            budget.reserve_for_agent(a2, AttemptKind.MODEL_REQUEST, provider_id="nvidia_nim")
        self.assertEqual(budget.used, 7)
        with self.assertRaises(RuntimeError):
            budget.reserve_for_agent(a2, AttemptKind.MODEL_REQUEST, provider_id="nvidia_nim")
        self.assertEqual(budget.used, 7)
        self.assertEqual(budget.agent_used("w2"), 4)

    def test_concurrent_sqlite_attempt_budget_cap(self) -> None:
        from duru.core.models import DuruPaths, TaskEnvelope
        from duru.data.task_store import DatabaseHandle, TaskStore

        with tempfile.TemporaryDirectory() as tmp:
            paths = DuruPaths(Path(tmp))
            db = DatabaseHandle(paths.db_path)
            task_store = TaskStore(paths, db)
            env = TaskEnvelope(task_id="task-concurrent-7", title="t", goal="g", workspace_path=tmp)
            task_store.enqueue(env)
            task_store.try_claim_task(env.task_id, worker_id="coord", lease_ttl_seconds=120, now_ts=1000.0)

            budget = AttemptBudget(
                task_store=task_store,
                task_id=env.task_id,
                worker_id="coord",
                max_attempts=MAX_TASK_ATTEMPTS_CAP,
                clock=lambda: 1001.0,
            )
            a1 = AgentSpec(agent_id="c1", role="researcher", read_only=True, max_attempts_share=5)
            a2 = AgentSpec(agent_id="c2", role="verifier", read_only=True, max_attempts_share=5)
            successes: list[int] = []
            lock = threading.Lock()

            def worker(agent: AgentSpec) -> None:
                for _ in range(5):
                    try:
                        n = budget.reserve_for_agent(agent, AttemptKind.MODEL_REQUEST, provider_id="ollama_local")
                        with lock:
                            successes.append(n)
                    except Exception:
                        pass

            t1 = threading.Thread(target=worker, args=(a1,))
            t2 = threading.Thread(target=worker, args=(a2,))
            t1.start()
            t2.start()
            t1.join()
            t2.join()

            self.assertEqual(len(successes), MAX_TASK_ATTEMPTS_CAP)
            self.assertEqual(budget.used, MAX_TASK_ATTEMPTS_CAP)
            self.assertLessEqual(budget.agent_used("c1"), 5)
            self.assertLessEqual(budget.agent_used("c2"), 5)

    def test_factory_registry_compatibility(self) -> None:
        dummy = _DummyMemoryStore()
        register_factory("test_phase3_1_memory_store", lambda: dummy)
        factory = get_factory("test_phase3_1_memory_store")
        self.assertIs(factory(), dummy)

    def test_core_import_boundaries_and_zero_circular_dependencies(self) -> None:
        deps: dict[str, set[str]] = collections.defaultdict(set)
        for py_file in SRC_DURU.rglob("*.py"):
            rel = py_file.relative_to(SRC_DURU).as_posix()
            pkg = rel.split("/")[0] if "/" in rel else "duru"
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("duru."):
                    target = node.module.split(".")[1]
                    if pkg == "core":
                        self.assertEqual(target, "core", f"duru.core must not import duru.{target} ({rel})")
                    if target != pkg:
                        deps[pkg].add(target)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith("duru."):
                            target = alias.name.split(".")[1]
                            if pkg == "core":
                                self.assertEqual(target, "core", f"duru.core must not import duru.{target} ({rel})")
                            if target != pkg:
                                deps[pkg].add(target)

        # Cycle detection (DFS)
        visiting: set[str] = set()
        visited: set[str] = set()

        def has_cycle(node_name: str) -> bool:
            if node_name in visiting:
                return True
            if node_name in visited:
                return False
            visiting.add(node_name)
            for nxt in deps.get(node_name, ()):
                if has_cycle(nxt):
                    return True
            visiting.remove(node_name)
            visited.add(node_name)
            return False

        for pkg in list(deps.keys()):
            self.assertFalse(has_cycle(pkg), f"Circular dependency detected involving duru.{pkg}")


if __name__ == "__main__":
    unittest.main()
