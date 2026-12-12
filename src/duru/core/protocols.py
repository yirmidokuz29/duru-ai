"""Core structural protocols for dependency inversion across Duru.ai layers.

All upper-layer services (redaction, quota, rate limiting, circuit breaking,
process execution, tool execution) are injected via these protocols so that
`core`, `providers`, and `execution` remain decoupled from `operations`.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from duru.core.models import AgentSpec, ExperienceRecord, SkillManifest, ToolSpec


@runtime_checkable
class Redactor(Protocol):
    """Sanitizes sensitive strings and structured payloads."""

    def redact_text(self, text: str) -> str: ...

    def redact_data(self, data: Any) -> Any: ...


@runtime_checkable
class QuotaTracker(Protocol):
    """Tracks provider quota windows and depletion state."""

    def can_use(self, provider_name: str, model: str | None = None) -> tuple[bool, str]: ...

    def record_usage(self, provider_name: str, **kwargs: Any) -> None: ...


@runtime_checkable
class RateLimiter(Protocol):
    """Enforces per-provider request rate limits."""

    def acquire(self, provider_name: str) -> bool: ...


@runtime_checkable
class CircuitBreaker(Protocol):
    """Protects provider calls against cascading failures."""

    def allow_request(self, provider_name: str) -> bool: ...

    def record_success(self, provider_name: str) -> None: ...

    def record_failure(self, provider_name: str, reason: str = "") -> None: ...


@runtime_checkable
class ProcessRunner(Protocol):
    """Runs bounded subprocess commands with timeout and cancellation."""

    def run(self, command: list[str], cwd: Path | None = None, timeout_sec: float | None = None) -> Any: ...


@runtime_checkable
class AttemptBudgetStore(Protocol):
    """Atomic persistence contract for reserving per-task attempt budget."""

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
    ) -> int: ...


@runtime_checkable
class ToolExecutor(Protocol):
    """Executes bounded workspace tools on behalf of a provider or orchestrator."""

    def execute(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]: ...


# ---------------------------------------------------------------------------
# Master Architecture V2 Protocols (Phase 3.1 — contracts only, zero concrete impl)
# ---------------------------------------------------------------------------


@runtime_checkable
class MemoryStoreProtocol(Protocol):
    """Layered memory store contract (Working, Episodic, Semantic, Project)."""

    def put(self, layer: str, key: str, payload: dict[str, Any], tags: tuple[str, ...] = ()) -> None: ...

    def query(self, layer: str, text: str, limit: int = 10) -> list[dict[str, Any]]: ...

    def get_context(self, workspace_key: str, budget: int) -> dict[str, Any]: ...


@runtime_checkable
class KnowledgeIndexProtocol(Protocol):
    """Local document and source index contract (SQLite FTS5 + fallback)."""

    def index_document(self, doc_id: str, title: str, content: str, source_meta: dict[str, Any]) -> None: ...

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]: ...

    def get_citations(self, doc_id: str) -> list[dict[str, Any]]: ...


@runtime_checkable
class SkillRegistryProtocol(Protocol):
    """Approved skill discovery and resolution contract."""

    def list_approved(self) -> list[SkillManifest]: ...

    def get_skill(self, name: str, version: str | None = None) -> SkillManifest | None: ...

    def resolve_for_task(self, task_type: str) -> list[SkillManifest]: ...


@runtime_checkable
class SkillValidatorProtocol(Protocol):
    """Skill security gate contract (SHA-256, permissions, quarantine)."""

    def verify_digest(self, manifest: SkillManifest) -> bool: ...

    def check_permissions(self, manifest: SkillManifest, policy: dict[str, Any]) -> bool: ...

    def is_quarantined(self, skill_id: str) -> bool: ...


@runtime_checkable
class AgentRunnerProtocol(Protocol):
    """Specialized agent execution contract (decoupled from provider)."""

    def run(self, agent_spec: AgentSpec, task_envelope: Any, budget: Any, tools: Any) -> dict[str, Any]: ...


@runtime_checkable
class ToolRegistryProtocol(Protocol):
    """Permission-gated tool registration and invocation contract."""

    def register(self, tool_spec: ToolSpec) -> None: ...

    def list_for_permissions(self, level: str) -> list[ToolSpec]: ...

    def invoke(self, name: str, args: dict[str, Any], caller_policy: dict[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class ToolGatewayProtocol(Protocol):
    """Provider-independent central tool execution gateway contract (Phase 3.4.6.2)."""

    @property
    def provider_id(self) -> str: ...

    @property
    def touched_files(self) -> list[str]: ...

    def execute_tool_call(self, tool_name: str, raw_arguments: str | dict[str, Any]) -> str: ...

    def run_authorized_action(
        self,
        tool_id: str,
        args: dict[str, Any],
        action: Any,
    ) -> dict[str, Any]: ...


@runtime_checkable
class ExperienceStoreProtocol(Protocol):
    """Task experience and reflection persistence contract."""

    def record_experience(self, record: ExperienceRecord) -> None: ...

    def find_similar(
        self, task_type: str, error_category: str | None = None, limit: int = 5
    ) -> list[ExperienceRecord]: ...


@runtime_checkable
class MetricsCollectorProtocol(Protocol):
    """Read-only provider and task performance metrics contract."""

    def record_latency(self, provider_id: str, ttft_ms: float, total_ms: float) -> None: ...

    def summarize(self, window_hours: int = 24) -> dict[str, Any]: ...


# ---------------------------------------------------------------------------
# Composition-Root Factory Registry (keeps lower layers decoupled from upper)
# ---------------------------------------------------------------------------
_FACTORIES: dict[str, Any] = {}


def register_factory(name: str, factory: Any) -> None:
    """Register a concrete factory from Composition Root (`duru.operations`)."""
    _FACTORIES[name] = factory


def get_factory(name: str) -> Any:
    """Retrieve a registered factory; raises RuntimeError if Composition Root not wired."""
    if name not in _FACTORIES:
        raise RuntimeError(
            f"Service factory '{name}' is not registered. Wire Composition Root (`duru.operations.bootstrap`)."
        )
    return _FACTORIES[name]
