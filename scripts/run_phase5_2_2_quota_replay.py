"""Replay recorded provider failures into an isolated Duru.ai takeover test."""

import argparse
import hashlib
import json
import re
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from duru.core.config import load_config
from duru.core.errors import ErrorCategory
from duru.data.lock_manager import normalize_path, paths_overlap
from duru.core.models import DuruPaths, HandoffPacket, TaskEnvelope, TaskStatus
from duru.execution.orchestrator import TaskOrchestrator
from duru.execution.process_manager import ManagedSubprocessRunner
from duru.providers.codex_cli import CodexPlusAdapter
from duru.providers.registry import ProviderRegistry


class EphemeralCodexRunner(ManagedSubprocessRunner):
    def __init__(self, state: Path):
        super().__init__()
        self.state = state

    def run(self, command, **options):
        env = dict(options["env"])
        env["CODEX_SQLITE_HOME"] = str(self.state)
        env.pop("NVIDIA_NIM_API_KEY", None)
        options["env"] = env
        if command[1] == "exec":
            command = [*command[:2], "--ephemeral", *command[2:]]
        return super().run(command, **options)


def load_evidence(packet_path: Path, audit_path: Path, *, provider: str, category: ErrorCategory, version: int):
    raw = packet_path.read_bytes()
    packet = HandoffPacket.from_dict(json.loads(raw))
    if (
        packet.handoff_version != version
        or packet.previous_provider != provider
        or packet.failure_category != category
        or (category == ErrorCategory.QUOTA_ERROR and not re.search(r"RESOURCE_EXHAUSTED.*\b429\b", packet.failure_reason))
        or packet.completed_steps or packet.touched_files or packet.file_checksums
        or packet.remaining_steps != ["G082.txt", "CODEX.txt", "NVIDIA.txt"]
    ):
        raise ValueError("The handoff does not match the required output-free provider failure.")
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line]
    evidence = next((record for record in records if
                     record.get("task_id") == packet.task_id
                     and record.get("provider_id") == packet.previous_provider
                     and record.get("event") == "provider_failed"
                     and record.get("details", {}).get("category") == category
                     and record["details"].get("reason") == packet.failure_reason), None)
    if evidence is None:
        raise ValueError("No matching provider failure in the historical audit log.")
    return packet, hashlib.sha256(raw).hexdigest(), evidence["timestamp"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--audit", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--codex-failed-packet", type=Path)
    parser.add_argument("--codex-audit", type=Path)
    args = parser.parse_args()
    if bool(args.codex_failed_packet) != bool(args.codex_audit):
        parser.error("Provide both Codex evidence paths or neither.")
    packet, packet_hash, observed_at = load_evidence(
        args.packet, args.audit, provider="antigravity_g082", category=ErrorCategory.QUOTA_ERROR, version=1)
    evidence = [(packet, packet_hash, observed_at)]
    if args.codex_failed_packet:
        codex_evidence = load_evidence(
            args.codex_failed_packet, args.codex_audit, provider="codex_plus",
            category=ErrorCategory.CONNECTION_ERROR, version=2)
        # Ensure this Codex failure actually followed the same G082 packet.
        import_record = next((json.loads(line) for line in args.codex_audit.read_text(encoding="utf-8").splitlines()
                              if '"recorded_quota_handoff_imported"' in line), {})
        details = import_record.get("details", {})
        if (import_record.get("task_id") != codex_evidence[0].task_id
                or details.get("source_task") != packet.task_id
                or details.get("source_packet_sha256") != packet_hash):
            raise ValueError("The Codex attempt is not linked to the supplied G082 evidence.")
        evidence.append(codex_evidence)
    source_id = packet.task_id
    config = load_config(args.stage / "config/providers.toml")
    codex = config.get_provider("codex_plus")
    if config.allow_paid or config.get_provider("antigravity_g035").enabled or codex.cost_tier != "subscription":
        raise ValueError("Provider cost or G035 policy does not permit this run.")
    work_dir = args.work_dir.resolve(strict=True)
    if any(paths_overlap(normalize_path(work_dir), normalize_path(path))
           for path in [args.stage, *config.protected_paths]):
        raise ValueError("Replay workspace must be separated from staging and protected paths.")
    root = Path(tempfile.mkdtemp(prefix="duru-p522-quota-", dir=work_dir))
    workspace = root / "workspace"
    workspace.mkdir()
    sqlite_state = root / "codex-state"
    sqlite_state.mkdir()

    config = replace(config, providers=[replace(entry, max_retries=0) for entry in config.providers])
    registry = ProviderRegistry()
    if args.codex_failed_packet:
        nvidia = config.get_provider("nvidia_nim")
        if nvidia.cost_tier != "free_tier" or nvidia.base_url != "https://integrate.api.nvidia.com/v1":
            raise ValueError("A free NVIDIA NIM endpoint is required.")
        provider = "nvidia_nim"
        registry.register(ProviderRegistry.from_config(config).get(provider))
    else:
        provider = "codex_plus"
        registry.register(CodexPlusAdapter(model=codex.model, timeout_seconds=codex.timeout_seconds,
                                           runner=EphemeralCodexRunner(sqlite_state)))
    orch = TaskOrchestrator(paths=DuruPaths(root / "queue"), config=config, registry=registry)
    files = {"G082.txt": "STEP_ONE_OK", "CODEX.txt": "STEP_TWO_OK", "NVIDIA.txt": "STEP_THREE_OK"}
    goal = (
        "Take over the whole artifact task from an empty workspace. The file names are historical labels; "
        "the current provider owns all remaining steps. Create only these three files with these exact "
        "UTF-8 values, without a BOM or final newline: "
        + ", ".join(f"{name} = {body}" for name, body in files.items())
        + ". Confirm their contents and finish."
    )
    env = TaskEnvelope(title="Phase 5.2.2 historical quota takeover", goal=goal, workspace_path=str(workspace),
                       planned_steps=list(files), acceptance_criteria=[goal], allow_paid=False,
                       metadata={"expected_files": list(files), "expected_artifact_sha256": {
                           name: hashlib.sha256(value.encode()).hexdigest() for name, value in files.items()},
                           "source_quota_task": source_id, "source_packet_sha256": packet_hash})
    task_id = orch.submit_task(env, enforce_approval_check=True)
    if orch.task_store.get_task_row(task_id)["status"] != TaskStatus.QUEUED:
        raise ValueError("Replay task is not eligible to run.")
    for saved, checksum, time in evidence:
        replay = replace(saved, task_id=task_id, workspace_path=str(workspace), original_goal=goal,
                         acceptance_criteria=env.acceptance_criteria, project_memory_snapshot={})
        orch.task_store.save_handoff(replay)
        event = "recorded_quota_handoff_imported" if saved.previous_provider == "antigravity_g082" else "recorded_connection_handoff_imported"
        orch.audit.log(event, task_id=task_id, provider_id=saved.previous_provider,
                       details={"source_task": saved.task_id, "source_packet_sha256": checksum, "observed_at": time})
    latest = evidence[-1][0]
    orch.task_store.update_progress(task_id, status=TaskStatus.PAUSED_HANDOFF, handoff_count=len(evidence),
                                    last_error_category=latest.failure_category,
                                    last_error_message=latest.failure_reason)
    print(json.dumps({"task_id": task_id, "source_task": source_id, "source_packet_sha256": packet_hash,
                      "observed_at": observed_at, "evidence_path": str(root), "g082_new_calls": 0}), flush=True)
    report = orch.run_task(task_id)
    actual_files = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                    for path in workspace.iterdir() if path.is_file()}
    exact = actual_files == env.metadata["expected_artifact_sha256"]
    print(json.dumps({"status": report.status, "final_provider": report.final_provider,
                      "attempts": report.provider_attempts, "verification": bool(report.verification and report.verification.passed),
                      "file_manifest_matches": exact, "handoff_count": report.handoff_count,
                      "failure_category": report.failure_category}, ensure_ascii=True), flush=True)
    return 0 if report.status == TaskStatus.COMPLETED and report.final_provider == provider and exact else 1


if __name__ == "__main__":
    sys.exit(main())
