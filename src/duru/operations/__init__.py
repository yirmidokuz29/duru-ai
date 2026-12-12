"""Duru.ai Operations Layer (Layer 8 — Composition Root).

Wires concrete implementations into `duru.core.protocols` factories and
`duru.core.models` default redactor without introducing reverse imports.
"""

from __future__ import annotations

from duru.core.models import set_default_redactor
from duru.core.protocols import register_factory
from duru.data.ai_memory_reader import AiMemoryV2Reader
from duru.data.episodic_memory import EpisodicMemoryStore
from duru.data.knowledge_store import KnowledgeStore
from duru.data.project_memory import ProjectMemoryV2Store
from duru.data.working_memory import WorkingMemoryStore
from duru.execution.process_manager import ManagedSubprocessRunner
from duru.execution.tool_executor import NVIDIA_TOOL_DEFINITIONS
from duru.execution.tool_registry import (
    ToolPermissionEnforcer,
    ToolRegistry,
    WorkspaceToolGateway,
    build_workspace_tool_registry,
    create_workspace_tool_gateway,
)
from duru.governance.redaction import redact_object, redact_text
from duru.governance.skill_approval import TrustedApprovalAuthority
from duru.governance.skill_security_gate import SkillQuarantineManager, SkillSecurityGate
from duru.intelligence.context_assembler import ContextAssembler
from duru.intelligence.prompt_builder import build_provider_prompt, detect_changed_files
from duru.intelligence.result_evaluator import ResultEvaluator
from duru.intelligence.skill_loader import SkillDiscovery, SkillLoader
from duru.intelligence.skill_package import SkillPackageValidator
from duru.intelligence.skill_registry import SkillRegistry
from duru.intelligence.strategy_selector import ExecutionStrategySelector
from duru.intelligence.task_classifier import TaskClassifier
from duru.operations.circuit_breaker import CircuitBreaker
from duru.operations import quota as quota_module
from duru.operations.rate_limiter import SlidingWindowRateLimiter


def bootstrap() -> None:
    """Wire all concrete implementations into Core protocols (idempotent)."""
    set_default_redactor(redact_text, redact_object)
    register_factory("circuit_breaker", CircuitBreaker)
    register_factory("quota_module", quota_module)
    register_factory("rate_limiter", SlidingWindowRateLimiter)
    register_factory("process_runner", ManagedSubprocessRunner)
    register_factory("nvidia_tool_definitions", NVIDIA_TOOL_DEFINITIONS)
    register_factory("prompt_builder", build_provider_prompt)
    register_factory("detect_changed_files", detect_changed_files)
    register_factory("working_memory", WorkingMemoryStore)
    register_factory("project_memory_v2", ProjectMemoryV2Store)
    register_factory("episodic_memory", EpisodicMemoryStore)
    register_factory("ai_memory_reader", AiMemoryV2Reader)
    register_factory("knowledge_store", KnowledgeStore)
    register_factory("task_classifier", TaskClassifier)
    register_factory("context_assembler", ContextAssembler)
    register_factory("execution_planner", ExecutionStrategySelector)
    register_factory("result_evaluator", ResultEvaluator)
    register_factory("skill_package_validator", SkillPackageValidator)
    register_factory("skill_security_gate", SkillSecurityGate)
    register_factory("skill_quarantine_manager", SkillQuarantineManager)
    register_factory("skill_registry", SkillRegistry)
    register_factory("skill_discovery", SkillDiscovery)
    register_factory("skill_loader", SkillLoader)
    register_factory("tool_registry", ToolRegistry)
    register_factory("workspace_tool_registry", build_workspace_tool_registry)
    register_factory("tool_permission_enforcer", ToolPermissionEnforcer)
    register_factory("tool_gateway", create_workspace_tool_gateway)
    register_factory("trusted_approval_authority", TrustedApprovalAuthority)


bootstrap()
