import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from duru.core.config import ProviderConfigEntry, load_config
from duru.core.errors import ErrorCategory
from duru.core.models import DuruPaths, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.providers.mock_providers import MockProvider, ScriptedAction
from duru.providers.registry import ProviderRegistry


G082, NVIDIA, OLLAMA = "antigravity_g082", "nvidia_nim", "ollama_local"
FILES = {"prepare.txt": "prepared", "finish.txt": "finished"}
STEPS = list(FILES)
HASHES = {name: hashlib.sha256(body.encode()).hexdigest() for name, body in FILES.items()}


class QuotaHandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.workspace = root / "workspace"
        self.workspace.mkdir()
        self.paths = DuruPaths(root / "state")
        self.registry = ProviderRegistry()
        config = load_config(Path(__file__).resolve().parents[1] / "config/providers.toml")
        self.assertFalse(config.allow_paid)
        self.assertIsNone(config.get_provider("antigravity_g035"))
        self.assertIsNone(config.get_provider("codex_plus"))
        chain_providers = [replace(p, max_retries=0) for p in config.ordered_providers()]
        chain_providers.append(
            ProviderConfigEntry(
                id=OLLAMA,
                display_name="Ollama Yerel Model",
                priority=99,
                cost_tier="free_tier",
                max_retries=0,
            )
        )
        config = replace(config, providers=tuple(chain_providers))
        self.orch = TaskOrchestrator(paths=self.paths, config=config, registry=self.registry)

    def add(self, provider, action, *, healthy=True):
        adapter = MockProvider(provider, actions=[action], healthy=healthy)
        self.registry.register(adapter)
        return adapter

    def submit(self):
        return self.orch.submit_task(TaskEnvelope(
            title="Independent quota handoff", goal="Produce the two exact artifacts",
            workspace_path=str(self.workspace), planned_steps=STEPS, allow_paid=False,
            metadata={"expected_files": STEPS, "expected_artifact_sha256": HASHES},
        ), enforce_approval_check=True)

    def g082_quota(self, *, partial=False, on_execute=None):
        return self.add(G082, ScriptedAction(
            succeeded=False, error_category=ErrorCategory.QUOTA_ERROR, status_code=429,
            error_message="Controlled quota test response", retry_after_seconds=120,
            files_to_write={STEPS[0]: FILES[STEPS[0]]} if partial else {},
            completed_steps=STEPS[:1] if partial else [],
            remaining_steps=STEPS[1:] if partial else STEPS,
            on_execute=on_execute,
        ))

    def history(self, task_id):
        return self.orch.task_store.get_handoff_history(task_id)

    def assert_empty_packet(self, entry):
        self.assertEqual(entry["previous_provider"], G082)
        self.assertEqual(entry["failure_category"], "QUOTA_ERROR")
        self.assertEqual(entry["handoff_version"], 1)
        self.assertEqual(entry["completed_steps"], [])
        self.assertEqual(entry["remaining_steps"], STEPS)
        self.assertEqual(entry["touched_files"], [])
        self.assertEqual(entry["file_checksums"], {})

    def test_quota_without_output_keeps_all_steps_pending(self):
        first = self.g082_quota()
        task = self.submit()
        self.assertNotEqual(self.orch.run_task(task).status, TaskStatus.COMPLETED)
        self.assertEqual(len(first.calls), 1)
        self.assertEqual(list(self.workspace.iterdir()), [])
        events = self.history(task)
        self.assertEqual(len(events), 1)
        self.assert_empty_packet(events[0])

    def test_quota_after_partial_output_persists_checkpoint_and_hash(self):
        first = self.g082_quota(partial=True)
        task = self.submit()
        self.assertNotEqual(self.orch.run_task(task).status, TaskStatus.COMPLETED)
        self.assertEqual(len(first.calls), 1)
        entry, = self.history(task)
        self.assertEqual(entry["failure_category"], "QUOTA_ERROR")
        self.assertEqual(entry["completed_steps"], STEPS[:1])
        self.assertEqual(entry["remaining_steps"], STEPS[1:])
        self.assertEqual(entry["touched_files"], STEPS[:1])
        self.assertEqual(entry["file_checksums"], {STEPS[0]: HASHES[STEPS[0]]})
        checkpoint = self.orch.task_store.get_latest_checkpoint(task)
        self.assertEqual(checkpoint.completed_steps, STEPS[:1])
        self.assertEqual(checkpoint.remaining_steps, STEPS[1:])

    def test_nvidia_starts_at_first_step_after_output_free_quota(self):
        first = self.g082_quota()
        second = self.add(NVIDIA, ScriptedAction(files_to_write=FILES, completed_steps=STEPS))
        task = self.submit()
        result = self.orch.run_task(task)
        self.assertEqual((result.status, result.final_provider), (TaskStatus.COMPLETED, NVIDIA))
        self.assertTrue(result.verification.passed)
        self.assertEqual([len(first.calls), len(second.calls)], [1, 1])
        self.assert_empty_packet(second.received_handoffs[0].to_dict())
        self.assertEqual({p.name: p.read_text() for p in self.workspace.iterdir()}, FILES)

    def test_nvidia_resumes_partial_output_without_rewriting_it(self):
        snapshots = []
        prior = self.workspace / STEPS[0]
        self.g082_quota(partial=True, on_execute=lambda *_: snapshots.append(
            (prior.read_bytes(), prior.stat().st_mtime_ns)))
        second = self.add(NVIDIA, ScriptedAction(
            files_to_write={STEPS[1]: FILES[STEPS[1]]}, completed_steps=STEPS[1:]))
        result = self.orch.run_task(self.submit())
        self.assertEqual((result.status, result.final_provider), (TaskStatus.COMPLETED, NVIDIA))
        self.assertTrue(result.verification.passed)
        self.assertEqual((prior.read_bytes(), prior.stat().st_mtime_ns), snapshots[0])
        packet = second.received_handoffs[0]
        self.assertEqual(packet.completed_steps, STEPS[:1])
        self.assertEqual(packet.remaining_steps, STEPS[1:])
        self.assertEqual(packet.file_checksums, {STEPS[0]: HASHES[STEPS[0]]})

    def test_ollama_takes_over_when_nvidia_execution_is_unavailable(self):
        self.g082_quota()
        second = self.add(NVIDIA, ScriptedAction(succeeded=False, error_category=ErrorCategory.CONNECTION_ERROR,
                                                 error_message="Controlled connectivity failure"))
        third = self.add(OLLAMA, ScriptedAction(files_to_write=FILES, completed_steps=STEPS))
        task = self.submit()
        result = self.orch.run_task(task)
        self.assertEqual((result.status, result.final_provider), (TaskStatus.COMPLETED, OLLAMA))
        self.assertTrue(result.verification.passed)
        self.assertEqual([entry["previous_provider"] for entry in self.history(task)], [G082, NVIDIA])
        self.assert_empty_packet(second.received_handoffs[0].to_dict())
        packet = third.received_handoffs[0]
        self.assertEqual(packet.failure_category, ErrorCategory.CONNECTION_ERROR)
        self.assertEqual((packet.completed_steps, packet.remaining_steps), ([], STEPS))

    def test_unhealthy_nvidia_does_not_replace_valid_g082_checkpoint(self):
        self.g082_quota(partial=True)
        second = self.add(NVIDIA, ScriptedAction(), healthy=False)
        third = self.add(OLLAMA, ScriptedAction(files_to_write={STEPS[1]: FILES[STEPS[1]]}, completed_steps=STEPS[1:]))
        result = self.orch.run_task(self.submit())
        self.assertEqual((result.status, result.final_provider), (TaskStatus.COMPLETED, OLLAMA))
        self.assertTrue(result.verification.passed)
        self.assertEqual(second.calls, [])
        self.assertIn({"provider_id": NVIDIA, "outcome": "health_check_failed", "error_category": "CONNECTION_ERROR"},
                      result.provider_attempts)
        self.assertEqual(third.received_handoffs[0].previous_provider, G082)
        self.assertEqual(third.received_handoffs[0].file_checksums, {STEPS[0]: HASHES[STEPS[0]]})
