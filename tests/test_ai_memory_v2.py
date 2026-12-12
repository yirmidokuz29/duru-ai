import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from duru.intelligence.ai_memory_startup import DOCUMENTS, prepare_provider_envelope
from duru.core.errors import ErrorCategory
from duru.core.models import TaskEnvelope
from duru.execution.orchestrator import TaskOrchestrator
from tests._ai_memory_fixture import stage_synthetic_ai_memory


class ProductionStartupTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name)
        stage_synthetic_ai_memory(self.source, self, documents=DOCUMENTS)
        self.orchestrator = object.__new__(TaskOrchestrator)
        self.adapter = Mock()
        self.envelope = TaskEnvelope(title="Test", goal="sentetik görev", workspace_path=str(self.source))

    def test_new_attempt_and_handoff(self):
        handoff = Mock()
        with patch("duru.execution.orchestrator.startup_root", return_value=self.source):
            self.orchestrator._safe_execute(self.adapter, self.envelope, None, self.source)
            self.orchestrator._safe_execute(self.adapter, self.envelope, handoff, self.source)
        self.assertEqual(self.adapter.execute.call_count, 2)
        for call in self.adapter.execute.call_args_list:
            self.assertTrue(call.args[0].goal.endswith(self.envelope.goal))
            self.assertIn("AIM-V2-PROTECT", call.args[0].goal)
        self.assertIs(self.adapter.execute.call_args.args[1], handoff)
        self.assertEqual(self.envelope.goal, "sentetik görev")

    def test_tampered_or_missing_rule_blocks_provider(self):
        file = self.source / DOCUMENTS[0]
        file.write_text("invalid", encoding="utf-8")
        with patch("duru.execution.orchestrator.startup_root", return_value=self.source):
            for _ in range(2):
                result = self.orchestrator._safe_execute(self.adapter, self.envelope, None, self.source)
                self.assertEqual(result.error_category, ErrorCategory.POLICY_BLOCK)
                file.unlink(missing_ok=True)
        self.adapter.execute.assert_not_called()

    def test_paid_request_rejected(self):
        self.envelope.allow_paid = True
        with self.assertRaises(ValueError):
            prepare_provider_envelope(self.source, self.envelope)

