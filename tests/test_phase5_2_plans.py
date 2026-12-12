import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from duru.core.config import ProviderConfigEntry, load_config
from duru.core.errors import DuplicateTaskExecutionError, ErrorCategory, WorkspaceLockConflictError
from duru.core.models import DuruPaths, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.verifier import VerificationRunner
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.registry import ProviderRegistry
from tests.test_phase2_orchestrator import FakeClock


IDS = ["antigravity_g082", "nvidia_nim", "ollama_local"]


def step(key, dependencies=()):
    return {
        "key": key, "depends_on": list(dependencies), "goal": f"Write {key}.txt",
        "acceptance_criteria": [f"File bytes equal {key}"],
        "artifacts": {f"{key}.txt": hashlib.sha256(key.encode()).hexdigest()},
    }


class Phase52Tests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.paths = DuruPaths(root / "state")
        self.workspace = root / "workspace"
        self.workspace.mkdir()
        self.clock = FakeClock()
        config = load_config(Path(__file__).resolve().parents[1] / "config/providers.toml")
        chain_providers = [replace(p, max_retries=0) for p in config.ordered_providers()]
        chain_providers.append(
            ProviderConfigEntry(
                id="ollama_local",
                display_name="Ollama Yerel Model",
                priority=99,
                cost_tier="free_tier",
                max_retries=0,
            )
        )
        self.config = replace(config, providers=tuple(chain_providers))
        self.registry = ProviderRegistry()

    def orchestrator(self):
        return TaskOrchestrator(paths=self.paths, config=self.config, registry=self.registry, clock=self.clock)

    def envelope(self):
        return TaskEnvelope(title="Plan", goal="Complete required outputs", workspace_path=str(self.workspace))

    def use(self, provider, *actions):
        adapter = MockProvider(provider, actions=list(actions))
        self.registry.register(adapter)
        return adapter

    def test_dependency_enforcement_and_restart_skip_completed(self):
        provider = self.use(IDS[0], ScriptedAction(files_to_write={"first.txt": "first"}),
                            ScriptedAction(files_to_write={"second.txt": "second"}))
        first_worker = self.orchestrator()
        parent = first_worker.submit_task(self.envelope(), plan=[step("second", ["first"]), step("first")])
        first, second = [row["task_id"] for row in first_worker.task_store.plan_children(parent)]
        first_worker.plans.advance()
        with self.assertRaises(DuplicateTaskExecutionError):
            first_worker.run_task(second)
        self.assertEqual(first_worker.run_task(first).status, TaskStatus.COMPLETED)
        self.assertIsNotNone(first_worker.task_store.get_latest_checkpoint(first))

        restarted = self.orchestrator()
        restarted.plans.advance()
        self.assertEqual(restarted.run_task(second).status, TaskStatus.COMPLETED)
        restarted.plans.advance()
        restarted.plans.advance()
        self.assertEqual([call["task_id"] for call in provider.calls], [first, second])
        overview = restarted.plans.overview(parent)
        self.assertEqual(overview["status"], TaskStatus.COMPLETED)
        self.assertEqual(overview["completed"], 2)
        self.assertTrue(overview["verification"]["passed"])
        self.assertEqual(overview["children"][1]["depends_on"], [first])

    def test_interrupted_child_recovers_without_restarting_previous_child(self):
        provider = self.use(IDS[0], ScriptedAction(files_to_write={"a.txt": "a"}),
                            ScriptedAction(files_to_write={"b.txt": "b"}))
        old = self.orchestrator()
        parent = old.submit_task(self.envelope(), plan=[step("a"), step("b", ["a"])])
        a, b = [row["task_id"] for row in old.task_store.plan_children(parent)]
        old.plans.advance()
        old.run_task(a)
        old.plans.advance()
        old.task_store.try_claim_task(b, worker_id=old.worker_id, lease_ttl_seconds=1, now_ts=self.clock())
        self.clock.advance(2)
        new = self.orchestrator()
        new.recover_interrupted_tasks()
        new.run_task(b)
        new.plans.advance()
        self.assertEqual([c["task_id"] for c in provider.calls], [a, b])
        self.assertEqual(new.plans.overview(parent)["status"], TaskStatus.COMPLETED)

    def test_missing_and_wrong_content_fail_closed(self):
        for action in (ScriptedAction(), ScriptedAction(files_to_write={"output.txt": "wrong"})):
            with self.subTest(files=action.files_to_write):
                adapter = self.use(IDS[0], action)
                orch = self.orchestrator()
                parent = orch.submit_task(self.envelope(), plan=[step("output"), step("blocked", ["output"])])
                orch.plans.advance()
                child = orch.task_store.plan_children(parent)[0]["task_id"]
                result = orch.run_task(child)
                self.assertEqual(result.status, TaskStatus.FAILED_VERIFICATION)
                self.assertFalse(result.verification.passed)
                orch.plans.advance()
                self.assertEqual(orch.plans.overview(parent)["status"], TaskStatus.FAILED_VERIFICATION)
                self.assertEqual(len(adapter.calls), 1)

    def test_parent_verifies_children_again(self):
        self.use(IDS[0], ScriptedAction(files_to_write={"output.txt": "output"}))
        orch = self.orchestrator()
        parent = orch.submit_task(self.envelope(), plan=[step("output")])
        orch.plans.advance()
        child = orch.task_store.plan_children(parent)[0]["task_id"]
        self.assertEqual(orch.run_task(child).status, TaskStatus.COMPLETED)
        (self.workspace / "output.txt").write_text("wrong", encoding="utf-8")
        orch.plans.advance()
        self.assertFalse(orch.task_store.get_report(parent)["verification"]["passed"])
        self.assertEqual(orch.task_store.get_task_row(parent)["status"], TaskStatus.FAILED_VERIFICATION)

    def test_registered_content_check_rejects_hash_matching_invalid_json(self):
        body = "{broken"
        self.use(IDS[0], ScriptedAction(files_to_write={"data.json": body}))
        orch = self.orchestrator()
        spec = step("data")
        spec.update(artifacts={"data.json": hashlib.sha256(body.encode()).hexdigest()}, checks=["json_syntax"])
        parent = orch.submit_task(self.envelope(), plan=[spec])
        orch.plans.advance()
        child = orch.task_store.plan_children(parent)[0]["task_id"]
        report = orch.run_task(child)
        checks = {check.name: check.passed for check in report.verification.checks}
        self.assertTrue(checks["expected_artifact_sha256"])
        self.assertFalse(checks["json_syntax"])
        self.assertEqual(report.status, TaskStatus.FAILED_VERIFICATION)

    def test_cycle_is_rejected_atomically(self):
        orch = self.orchestrator()
        with self.assertRaisesRegex(ValueError, "Döngüsel"):
            orch.submit_task(self.envelope(), plan=[step("a", ["b"]), step("b", ["a"])])
        self.assertEqual(orch.task_store.list_tasks(), [])

    def test_child_high_risk_approval_cannot_be_bypassed(self):
        orch = self.orchestrator()
        spec = step("output")
        spec["goal"] = "git push"
        parent = orch.submit_task(self.envelope(), enforce_approval_check=True, plan=[spec])
        orch.plans.advance()
        self.assertEqual(orch.task_store.get_task_row(parent)["status"], TaskStatus.NEEDS_APPROVAL)
        self.assertIn("git push", orch.task_store.task_approval_reason(parent))
        self.assertTrue(orch.approve_task(parent))
        self.assertEqual(orch.task_store.get_task_row(parent)["status"], TaskStatus.PENDING)

    def test_three_automatic_handoffs_timeout_quota_and_priority_recovery(self):
        a = self.use(IDS[0], ScriptedAction(
            succeeded=False, files_to_write={"a.txt": "a"}, completed_steps=["a"], remaining_steps=["b", "c"],
            error_category=ErrorCategory.TIMEOUT_ERROR, error_message="controlled timeout",
        ), ScriptedAction(files_to_write={"independent.txt": "ok"}))
        b = self.use(IDS[1], ScriptedAction(
            succeeded=False, files_to_write={"b.txt": "b"}, completed_steps=["b"], remaining_steps=["c"],
            error_category=ErrorCategory.QUOTA_ERROR, error_message="controlled quota",
        ))
        c = self.use(IDS[2], ScriptedAction(files_to_write={"c.txt": "c"}, completed_steps=["c"]))
        orch = self.orchestrator()
        env = self.envelope()
        env.planned_steps = ["a", "b", "c"]
        result = orch.run_task(orch.submit_task(env))
        self.assertEqual(result.status, TaskStatus.COMPLETED)
        self.assertEqual(result.final_provider, IDS[2])
        self.assertEqual([len(p.calls) for p in (a, b, c)], [1, 1, 1])
        history = orch.task_store.get_handoff_history(env.task_id)
        self.assertEqual([entry["failure_category"] for entry in history], ["TIMEOUT_ERROR", "QUOTA_ERROR"])
        self.assertEqual(b.received_handoffs[0].completed_steps, ["a"])
        self.assertEqual(c.received_handoffs[0].completed_steps, ["a", "b"])
        self.assertEqual(c.received_handoffs[0].remaining_steps, ["c"])
        self.assertEqual({p.name: p.read_text() for p in self.workspace.iterdir()}, {f"{x}.txt": x for x in "abc"})
        self.clock.advance(3600)
        self.assertEqual(orch.run_task(orch.submit_task(self.envelope())).final_provider, IDS[0])

    def test_renewed_workspace_lock_blocks_competing_worker(self):
        first = self.orchestrator()
        second = self.orchestrator()
        task = first.submit_task(self.envelope())
        first.task_store.try_claim_task(task, worker_id=first.worker_id, lease_ttl_seconds=10, now_ts=self.clock())
        first.lock_manager.acquire(self.workspace, task_id=task, worker_id=first.worker_id, ttl_seconds=10)
        self.clock.advance(8)
        first.task_store.renew_lease(task, worker_id=first.worker_id, lease_ttl_seconds=10, now_ts=self.clock())
        self.clock.advance(5)
        other = second.submit_task(self.envelope())
        with self.assertRaises(WorkspaceLockConflictError):
            second.run_task(other)
        second.lock_manager.release(self.workspace, task_id=other, worker_id=second.worker_id)
        with self.assertRaises(WorkspaceLockConflictError):
            second.run_task(other)

    def test_scanner_detects_secret_even_in_test_named_directory(self):
        location = self.workspace / "tests"
        location.mkdir()
        (location / "sample.txt").write_text("nvapi-" + "SyntheticLeakForAssertion987654321", encoding="utf-8")
        result = VerificationRunner().verify(self.envelope(), self.workspace, provider_reported_success=True)
        self.assertFalse(result.passed)
        self.assertIn("tests/sample.txt", next(c.detail for c in result.checks if c.name == "workspace_secret_hygiene"))
