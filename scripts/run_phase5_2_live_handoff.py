"""Exercise the real provider chain with controlled transitions in a fresh directory."""

import argparse
import tempfile
import hashlib
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

project = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(project))

from duru.core.config import load_config
from duru.core.errors import ErrorCategory
from duru.data.lock_manager import paths_overlap, normalize_path
from duru.core.models import DuruPaths, TaskEnvelope, VerificationCheckResult
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.verifier import VerificationRunner
from duru.providers.base import ProviderExecutionResult
from duru.providers.registry import ProviderRegistry

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--work-dir", required=True, type=Path, help="Existing isolated parent for test state.")
parser.add_argument("--live", required=True, action="store_true", help="Run the real providers.")
args = parser.parse_args()
config = load_config(project / "config/providers.toml")
parent = args.work_dir.resolve(strict=True)
if not parent.is_dir() or paths_overlap(normalize_path(parent), normalize_path(project)):
    parser.error("Choose an existing isolated directory outside the source tree.")
if any(paths_overlap(normalize_path(parent), normalize_path(item)) for item in config.protected_paths):
    parser.error("The chosen directory overlaps a protected location.")
root = Path(tempfile.mkdtemp(prefix="duru-phase52-chain-", dir=parent))
workspace = root / "workspace"
workspace.mkdir()
print(json.dumps({"evidence_path": str(root)}), flush=True)
ids = ["antigravity_g082", "codex_plus", "nvidia_nim"]
assert not config.allow_paid and not config.get_provider("antigravity_g035").enabled
config = replace(config, providers=[replace(p, max_retries=0) for p in config.providers])
nvidia_key = os.environ.pop("NVIDIA_NIM_API_KEY", None)
assert nvidia_key, "NVIDIA key unavailable"
actual = ProviderRegistry.from_config(config)
actual.get("nvidia_nim")._api_key_provider = lambda: nvidia_key
files = {"G082.txt": "G082_OK", "CODEX.txt": "G082_OK -> CODEX_OK", "NVIDIA.txt": "G082_OK -> CODEX_OK -> NVIDIA_OK"}
steps = list(files)
observations = []


class LiveStep:
    def __init__(self, index):
        self.index = index
        self.provider_id = ids[index]
        self.delegate = actual.get(self.provider_id)

    def capabilities(self):
        return self.delegate.capabilities()

    def health_check(self):
        return self.delegate.health_check()

    def execute(self, envelope, handoff, workspace_dir):
        index = self.index
        completed = steps[:index]
        if index:
            assert handoff.previous_provider == ids[index - 1]
            assert handoff.completed_steps == completed
            assert handoff.remaining_steps == steps[index:]
            assert set(handoff.touched_files) == set(completed)
        prior = {}
        for name in completed:
            existing = workspace_dir / name
            data = existing.read_bytes()
            assert data.decode().rstrip("\r\n") == files[name]
            assert handoff.file_checksums[name] == hashlib.sha256(data).hexdigest()
            prior[name] = (data, existing.stat().st_mtime_ns)
        assert {p.name for p in workspace_dir.iterdir()} == set(completed)
        name = steps[index]
        prior_instruction = (" First read " + ", ".join(completed) + " to confirm all previous outputs; keep them byte-for-byte unchanged.") if completed else ""
        goal = f"Create only the relative file {name} with this exact text (no surrounding quotes): \"{files[name]}\"." + prior_instruction
        goal += " Call the file-write tool once, then stop and respond Done. Do not write any other file."
        child = replace(envelope, goal=goal, planned_steps=[name], acceptance_criteria=[goal])
        result = self.delegate.execute(child, handoff, workspace_dir)
        observation = {"provider": self.provider_id, "real_response_success": result.succeeded, "real_error": result.error_category, "touched_files": result.touched_files}
        observations.append(observation)
        print(json.dumps(observation), flush=True)
        if not result.succeeded:
            return result
        assert (workspace_dir / name).read_text(encoding="utf-8").rstrip("\r\n") == files[name]
        assert {p.name for p in workspace_dir.iterdir()} == set(steps[:index+1])
        for earlier, (data, mtime) in prior.items():
            path = workspace_dir / earlier
            assert (path.read_bytes(), path.stat().st_mtime_ns) == (data, mtime)
        if index == 2:
            return replace(result, completed_steps=[name], remaining_steps=[], touched_files=[name])
        category = (ErrorCategory.TIMEOUT_ERROR, ErrorCategory.QUOTA_ERROR)[index]
        return ProviderExecutionResult(
            succeeded=False, completed_steps=[name], remaining_steps=steps[index+1:],
            touched_files=[name], error_category=category,
            error_message=f"CONTROLLED_PHASE52_{category.value}",
        )


def verify(envelope, path):
    passed = {p.name for p in path.iterdir()} == set(files)
    passed = passed and all((path / name).read_text(encoding="utf-8").rstrip("\r\n") == value for name, value in files.items())
    return VerificationCheckResult("exact_chain_files", passed, "Three exact outputs in isolated workspace")


registry = ProviderRegistry()
for i in range(len(ids)):
    registry.register(LiveStep(i))
orch = TaskOrchestrator(paths=DuruPaths(root / "chain_queue"), config=config, registry=registry, verifier=VerificationRunner([verify]))
task_id = orch.submit_task(TaskEnvelope.from_dict(dict(
    title="Phase 5.2 live three-provider handoff",
    goal="Produce three verified files with the existing supplier chain.",
    workspace_path=str(workspace), planned_steps=steps, allow_paid=False,
)), enforce_approval_check=True)
print(json.dumps({"task_id": task_id}), flush=True)
report = orch.run_task(task_id)
history = orch.task_store.get_handoff_history(task_id)
print(json.dumps({"status": report.status, "final_provider": report.final_provider, "failure": report.failure_reason,
                  "verification": report.verification.passed if report.verification else None,
                  "handoffs": [{"provider": e["previous_provider"], "reason": e["failure_reason"], "done": e["completed_steps"], "remaining": e["remaining_steps"]} for e in history],
                  "allow_paid": False, "observed": observations}, ensure_ascii=True), flush=True)
if report.status.value != "COMPLETED" or report.final_provider != ids[-1] or len(history) != 2 or len(observations) != 3:
    sys.exit(1)
