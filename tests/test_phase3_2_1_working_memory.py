"""Faz 3.2.1 — Working Memory Foundation birim, izolasyon ve eşzamanlılık testleri."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.errors import ErrorCategory
from duru.core.models import CheckpointRecord, HandoffPacket
from duru.core.protocols import MemoryStoreProtocol, get_factory
from duru.data.task_store import DatabaseHandle
from duru.data.working_memory import (
    WorkingMemoryError,
    WorkingMemoryIsolationError,
    WorkingMemoryStatus,
    WorkingMemoryStore,
)


class TestPhase321WorkingMemory(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws_a = self.root / "ws_alpha"
        self.ws_b = self.root / "ws_beta"
        self.ws_a.mkdir()
        self.ws_b.mkdir()
        self.db = DatabaseHandle(self.root / "duru.sqlite3")
        self.store = WorkingMemoryStore(self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_create_and_retrieve_working_memory(self) -> None:
        self.assertIsInstance(self.store, MemoryStoreProtocol)
        rec = self.store.create_context(
            "task-001",
            self.ws_a,
            context={"goal": "Implement working memory", "step": 1},
            provider_id="antigravity_g082",
        )
        self.assertEqual(rec.task_id, "task-001")
        self.assertEqual(rec.status, WorkingMemoryStatus.ACTIVE)
        self.assertEqual(rec.context["step"], 1)

        fetched = self.store.get_task_context("task-001", self.ws_a)
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched.task_id, "task-001")
        self.assertEqual(fetched.context["goal"], "Implement working memory")
        self.assertEqual(fetched.current_provider, "antigravity_g082")

    def test_02_update_context_and_secret_redaction(self) -> None:
        self.store.create_context("task-002", self.ws_a, context={"note": "init"})
        updated = self.store.update_context(
            "task-002",
            self.ws_a,
            {"step": 2, "leaked": "sk-proj-1234567890abcdefghijklmnop"},
        )
        self.assertEqual(updated.context["note"], "init")
        self.assertEqual(updated.context["step"], 2)
        self.assertNotIn("sk-proj-1234567890", str(updated.context["leaked"]))

    def test_03_workspace_isolation_and_unauthorized_access(self) -> None:
        self.store.create_context("task-iso", self.ws_a, context={"secret_plan": "alpha-only"})
        with self.assertRaises(WorkingMemoryIsolationError):
            self.store.get_task_context("task-iso", self.ws_b)
        with self.assertRaises(WorkingMemoryIsolationError):
            self.store.update_context("task-iso", self.ws_b, {"hijack": True})
        with self.assertRaises(WorkingMemoryIsolationError):
            self.store.clear_context("task-iso", self.ws_b)

        # Original memory must remain intact
        intact = self.store.get_task_context("task-iso", self.ws_a)
        assert intact is not None
        self.assertEqual(intact.context["secret_plan"], "alpha-only")

    def test_04_invalid_task_id_rejected(self) -> None:
        for bad_id in ("", "   ", "../escape"):
            with self.assertRaises(ValueError):
                self.store.create_context(bad_id, self.ws_a)

    def test_05_checkpoint_save_restore_and_corrupted_record_handling(self) -> None:
        self.store.create_context("task-cp", self.ws_a, context={"phase": "running"})
        cp = CheckpointRecord(
            task_id="task-cp",
            provider_id="nvidia_nim",
            step_index=2,
            completed_steps=["s1", "s2"],
            remaining_steps=["s3"],
            touched_files=["a.py"],
        )
        self.store.save_checkpoint("task-cp", self.ws_a, cp)
        restored = self.store.restore_from_checkpoint("task-cp", self.ws_a)
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(restored["step_index"], 2)
        self.assertEqual(restored["remaining_steps"], ["s3"])

        # Corrupt checkpoint JSON directly in SQLite; restore must handle safely without crashing
        with self.db.connect() as conn:
            conn.execute("UPDATE working_memory SET checkpoint_json = '{broken' WHERE task_id = 'task-cp'")
            conn.commit()
        corrupted = self.store.restore_from_checkpoint("task-cp", self.ws_a)
        self.assertIsNone(corrupted)
        # Main context remains intact
        still_ok = self.store.get_task_context("task-cp", self.ws_a)
        assert still_ok is not None
        self.assertEqual(still_ok.context["phase"], "running")

    def test_06_handoff_preserves_task_id_and_context(self) -> None:
        self.store.create_context("task-ho", self.ws_a, context={"goal": "build"}, provider_id="antigravity_g082")
        packet = HandoffPacket(
            task_id="task-ho",
            original_goal="build",
            workspace_path=str(self.ws_a),
            handoff_version=1,
            previous_provider="antigravity_g082",
            failure_category=ErrorCategory.QUOTA_ERROR,
            failure_reason="quota exceeded",
            completed_steps=["step1"],
            remaining_steps=["step2"],
            touched_files=["f1.py"],
        )
        after = self.store.apply_handoff("task-ho", self.ws_a, packet, next_provider="nvidia_nim")
        self.assertEqual(after.task_id, "task-ho")
        self.assertEqual(after.handoff_version, 1)
        self.assertEqual(after.current_provider, "nvidia_nim")
        self.assertEqual(after.context["goal"], "build")
        self.assertEqual(after.context["remaining_steps"], ["step2"])

    def test_07_lifecycle_completed_paused_resumed_failed_and_clear(self) -> None:
        self.store.create_context("task-lc1", self.ws_a, context={"k": "v"})
        self.assertEqual(self.store.pause_task("task-lc1", self.ws_a).status, WorkingMemoryStatus.PAUSED)
        self.assertEqual(self.store.resume_task("task-lc1", self.ws_a).status, WorkingMemoryStatus.ACTIVE)
        self.assertEqual(self.store.complete_task("task-lc1", self.ws_a, summary="done").status, WorkingMemoryStatus.COMPLETED)
        self.store.clear_context("task-lc1", self.ws_a)
        self.assertIsNone(self.store.get_task_context("task-lc1", self.ws_a))

        self.store.create_context("task-lc2", self.ws_a, context={"k": "v2"})
        failed = self.store.fail_task("task-lc2", self.ws_a, reason="timeout")
        self.assertEqual(failed.status, WorkingMemoryStatus.FAILED)
        self.assertEqual(failed.context["failure_reason"], "timeout")

    def test_08_concurrent_updates_preserve_consistency(self) -> None:
        self.store.create_context("task-conc", self.ws_a, context={"count": 0})
        errors: list[Exception] = []

        def writer(idx: int) -> None:
            try:
                self.store.update_context("task-conc", self.ws_a, {f"w_{idx}": idx})
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        rec = self.store.get_task_context("task-conc", self.ws_a)
        assert rec is not None
        for i in range(6):
            self.assertEqual(rec.context[f"w_{i}"], i)

    def test_09_protocol_layer_boundaries_and_ai_memory_readonly(self) -> None:
        # AI-Memory V2 or non-working layers must be rejected
        for forbidden_layer in ("ai_memory", "project", "episodic", "semantic"):
            with self.assertRaises(WorkingMemoryError):
                self.store.put(forbidden_layer, "k", {"workspace_path": str(self.ws_a)})

        self.store.put("working", "task-proto", {"workspace_path": str(self.ws_a), "note": "hello"})
        found = self.store.query("working", "hello", limit=5)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["task_id"], "task-proto")

    def test_10_composition_root_factory_registered(self) -> None:
        factory = get_factory("working_memory")
        instance = factory(self.db)
        self.assertIsInstance(instance, WorkingMemoryStore)
        self.assertIsInstance(instance, MemoryStoreProtocol)


if __name__ == "__main__":
    unittest.main()
