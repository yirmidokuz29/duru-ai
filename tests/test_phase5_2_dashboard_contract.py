import unittest
from pathlib import Path

from duru.core.models import RuntimeMode
from duru.interfaces.dashboard.server import DashboardServer
from duru.interfaces.mcp.server import DuruMcpServer
from duru.providers.mock_providers import ScriptedAction
from tests.test_phase5_1_stability import _dash_req
from tests import test_phase5_2_plans as plan_test


class DashboardPlanContract(unittest.TestCase):
    def test_dashboard_and_mcp_share_persisted_plan(self):
        helpers = plan_test.Phase52Tests()
        helpers.setUp()
        self.addCleanup(helpers.doCleanups)
        helpers.use(plan_test.IDS[0], ScriptedAction(files_to_write={"first.txt": "first"}),
                    ScriptedAction(files_to_write={"second.txt": "second"}))
        orch = helpers.orchestrator()
        server = DashboardServer(
            orch, config_path=Path(__file__).resolve().parents[1] / "config/providers.toml", port=0,
            runtime_mode=RuntimeMode.TEST,
        )
        server.start()
        self.addCleanup(server.stop)
        code, submitted = _dash_req(server.port, "POST", "/api/tasks", csrf=server.csrf_token, body_obj={
            "title": "Plan contract", "goal": "Two exact outputs", "workspace_path": str(helpers.workspace),
            "plan": [plan_test.step("first"), plan_test.step("second", ["first"])],
        })
        self.assertEqual(code, 201)
        parent = submitted["task_id"]
        rows = orch.task_store.plan_children(parent)
        for row in rows:
            orch.plans.advance()
            orch.run_task(row["task_id"])
        orch.plans.advance()
        code, data = _dash_req(server.port, "GET", "/api/task-plans")
        self.assertEqual(code, 200)
        plan = data["plans"][0]
        self.assertEqual((plan["task_id"], plan["completed"]), (parent, 2))
        self.assertTrue(plan["verification"]["passed"])
        self.assertGreaterEqual(plan["elapsed_seconds"], 0)
        child = plan["children"][1]
        self.assertEqual(child["depends_on"], [rows[0]["task_id"]])
        self.assertEqual(child["provider"], plan_test.IDS[0])
        self.assertIsNone(child["active_provider"])
        self.assertEqual(child["previous_providers"], [])
        self.assertEqual(child["handoffs"], [])
        self.assertEqual(child["retries"], 0)
        self.assertTrue(child["verification"]["passed"])
        rpc_reply = DuruMcpServer(orch).handle_json_rpc({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_task_status", "arguments": {"task_id": parent}},
        })
        self.assertEqual(rpc_reply["result"]["structuredContent"]["plan"]["task_id"], parent)
