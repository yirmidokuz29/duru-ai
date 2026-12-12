"""Çekirdek veri modelleri, durum makinesi ve dizin tanımları.

Amaç:
    Görev zarfı (`TaskEnvelope`), yarım kalan görev devir paketi (`HandoffPacket`),
    checkpoint kayıtları, doğrulama özeti ve görev sonuç raporunun tek tip
    şemalarını sağlamak.

Çalışma Biçimi:
    Tüm modeller JSON'a serileştirilebilir ve diske yazılmadan önce
    `core.redaction` üzerinden sır temizliğinden geçirilir.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from duru.core.errors import ErrorCategory
from contextlib import contextmanager
from contextvars import ContextVar
from collections.abc import Callable, Iterator

_default_redact_text: Callable[[str], str] = lambda s: s
_default_redact_object: Callable[[Any], Any] = lambda o: o
_ctx_redact_text: ContextVar[Callable[[str], str] | None] = ContextVar("duru_redact_text", default=None)
_ctx_redact_object: ContextVar[Callable[[Any], Any] | None] = ContextVar("duru_redact_object", default=None)


def set_default_redactor(text_fn: Callable[[str], str], object_fn: Callable[[Any], Any]) -> None:
    """Process-level fallback redactor registered by Composition Root (`operations`)."""
    global _default_redact_text, _default_redact_object
    _default_redact_text = text_fn
    _default_redact_object = object_fn


@contextmanager
def redactor_scope(
    text_fn: Callable[[str], str],
    object_fn: Callable[[Any], Any],
) -> Iterator[None]:
    """Thread/async/test-isolated redactor injection via ContextVar."""
    tok_t = _ctx_redact_text.set(text_fn)
    tok_o = _ctx_redact_object.set(object_fn)
    try:
        yield
    finally:
        _ctx_redact_text.reset(tok_t)
        _ctx_redact_object.reset(tok_o)


def redact_text(text: str) -> str:
    fn = _ctx_redact_text.get()
    return (fn or _default_redact_text)(text)


def redact_object(obj: Any) -> Any:
    fn = _ctx_redact_object.get()
    return (fn or _default_redact_object)(obj)


def utc_now_iso() -> str:
    """UTC zaman damgasını ISO-8601 formatında döndürür."""
    return datetime.now(UTC).isoformat()


def generate_task_id() -> str:
    """Benzersiz görev kimliği üretir (`task-YYYYMMDD-<uuid8>`)."""
    stamp = datetime.now(UTC).strftime("%Y%m%d")
    return f"task-{stamp}-{uuid.uuid4().hex[:8]}"


class TaskStatus(StrEnum):
    """Görev yaşam döngüsü durumları."""

    PENDING = "PENDING"
    NEEDS_APPROVAL = "NEEDS_APPROVAL"
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    PAUSED_HANDOFF = "PAUSED_HANDOFF"
    RECOVERED_QUEUED = "RECOVERED_QUEUED"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"
    HALTED_AUTH_REQUIRED = "HALTED_AUTH_REQUIRED"
    HALTED_PAYMENT_REQUIRED = "HALTED_PAYMENT_REQUIRED"
    FAILED_NO_PROVIDER = "FAILED_NO_PROVIDER"
    FAILED_VERIFICATION = "FAILED_VERIFICATION"
    FAILED_EXHAUSTED = "FAILED_EXHAUSTED"
    FAILED_POLICY = "FAILED_POLICY"


TERMINAL_STATUSES = frozenset(
    {
        TaskStatus.COMPLETED,
        TaskStatus.CANCELLED,
        TaskStatus.HALTED_AUTH_REQUIRED,
        TaskStatus.HALTED_PAYMENT_REQUIRED,
        TaskStatus.FAILED_NO_PROVIDER,
        TaskStatus.FAILED_VERIFICATION,
        TaskStatus.FAILED_EXHAUSTED,
        TaskStatus.FAILED_POLICY,
    }
)

CLAIMABLE_STATUSES = frozenset(
    {
        TaskStatus.QUEUED,
        TaskStatus.PAUSED_HANDOFF,
        TaskStatus.RECOVERED_QUEUED,
    }
)


@dataclass(frozen=True, slots=True)
class DuruPaths:
    """Duru.ai çalışma zamanı dizin haritası."""

    root: Path

    @property
    def config_file(self) -> Path:
        return self.root / "config" / "providers.toml"

    @property
    def tasks_dir(self) -> Path:
        return self.root / "tasks"

    @property
    def inbox_dir(self) -> Path:
        return self.tasks_dir / "inbox"

    @property
    def active_dir(self) -> Path:
        return self.tasks_dir / "active"

    @property
    def completed_dir(self) -> Path:
        return self.tasks_dir / "completed"

    @property
    def failed_dir(self) -> Path:
        return self.tasks_dir / "failed"

    @property
    def checkpoints_dir(self) -> Path:
        return self.tasks_dir / "checkpoints"

    @property
    def handoffs_dir(self) -> Path:
        return self.tasks_dir / "handoffs"

    @property
    def reports_dir(self) -> Path:
        return self.tasks_dir / "reports"

    @property
    def memory_dir(self) -> Path:
        return self.root / "memory"

    @property
    def locks_dir(self) -> Path:
        return self.memory_dir / "locks"

    @property
    def db_path(self) -> Path:
        return self.memory_dir / "duru_state.db"

    @property
    def project_memory_json_path(self) -> Path:
        return self.memory_dir / "project_memory.json"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def audit_log_path(self) -> Path:
        return self.logs_dir / "audit.jsonl"

    def ensure_dirs(self) -> None:
        """Gerekli tüm çalışma zamanı alt klasörlerini oluşturur."""
        for directory in (
            self.inbox_dir,
            self.active_dir,
            self.completed_dir,
            self.failed_dir,
            self.checkpoints_dir,
            self.handoffs_dir,
            self.reports_dir,
            self.memory_dir,
            self.locks_dir,
            self.logs_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


@dataclass(slots=True)
class TaskEnvelope:
    """Kuyruğa giren her görev için standart görev zarfı."""

    title: str
    goal: str
    workspace_path: str
    task_id: str = field(default_factory=generate_task_id)
    acceptance_criteria: list[str] = field(default_factory=list)
    planned_steps: list[str] = field(default_factory=list)
    dedupe_key: str | None = None
    allow_paid: bool = False
    created_at: str = field(default_factory=utc_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        return dict(redact_object(payload))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TaskEnvelope:
        goal = str(data.get("goal", "")).strip()
        workspace_path = str(data.get("workspace_path", "")).strip()
        if not goal:
            raise ValueError("TaskEnvelope 'goal' alanı boş olamaz.")
        if not workspace_path:
            raise ValueError("TaskEnvelope 'workspace_path' alanı boş olamaz.")
        title = str(data.get("title") or goal[:60]).strip()
        raw_task_id = data.get("task_id")
        task_id = str(raw_task_id).strip() if raw_task_id else generate_task_id()
        dedupe_raw = data.get("dedupe_key")
        dedupe_key = str(dedupe_raw).strip() if dedupe_raw else None
        return cls(
            task_id=task_id,
            title=redact_text(title),
            goal=redact_text(goal),
            workspace_path=workspace_path,
            acceptance_criteria=[str(x) for x in data.get("acceptance_criteria", [])],
            planned_steps=[str(x) for x in data.get("planned_steps", [])],
            dedupe_key=dedupe_key,
            allow_paid=bool(data.get("allow_paid", False)),
            created_at=str(data.get("created_at") or utc_now_iso()),
            metadata=dict(redact_object(data.get("metadata") or {})),
        )


@dataclass(slots=True)
class HandoffPacket:
    """Yarım kalan bir görevin sonraki sağlayıcıya devredilen bağlam paketi."""

    task_id: str
    handoff_version: int
    original_goal: str
    workspace_path: str
    previous_provider: str
    failure_category: ErrorCategory
    failure_reason: str
    acceptance_criteria: list[str] = field(default_factory=list)
    completed_steps: list[str] = field(default_factory=list)
    remaining_steps: list[str] = field(default_factory=list)
    touched_files: list[str] = field(default_factory=list)
    file_checksums: dict[str, str] = field(default_factory=dict)
    test_results: list[dict[str, Any]] = field(default_factory=list)
    project_memory_snapshot: dict[str, Any] = field(default_factory=dict)
    last_output_summary: str = ""
    constraints: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return dict(redact_object(asdict(self)))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HandoffPacket:
        return cls(
            task_id=str(data["task_id"]),
            handoff_version=int(data.get("handoff_version", 1)),
            original_goal=redact_text(str(data["original_goal"])),
            workspace_path=str(data["workspace_path"]),
            previous_provider=str(data["previous_provider"]),
            failure_category=ErrorCategory(str(data["failure_category"])),
            failure_reason=redact_text(str(data.get("failure_reason", ""))),
            acceptance_criteria=[str(x) for x in data.get("acceptance_criteria", [])],
            completed_steps=[str(x) for x in data.get("completed_steps", [])],
            remaining_steps=[str(x) for x in data.get("remaining_steps", [])],
            touched_files=[str(x) for x in data.get("touched_files", [])],
            file_checksums={str(k): str(v) for k, v in (data.get("file_checksums") or {}).items()},
            test_results=list(redact_object(data.get("test_results") or [])),
            project_memory_snapshot=dict(redact_object(data.get("project_memory_snapshot") or {})),
            last_output_summary=redact_text(str(data.get("last_output_summary", ""))),
            constraints=[str(x) for x in data.get("constraints", [])],
            created_at=str(data.get("created_at") or utc_now_iso()),
        )


@dataclass(slots=True)
class CheckpointRecord:
    """Görev ilerlemesinin adım bazlı kalıcı anlık görüntüsü."""

    task_id: str
    step_index: int
    provider_id: str
    completed_steps: list[str] = field(default_factory=list)
    remaining_steps: list[str] = field(default_factory=list)
    touched_files: list[str] = field(default_factory=list)
    file_checksums: dict[str, str] = field(default_factory=dict)
    summary: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return dict(redact_object(asdict(self)))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CheckpointRecord:
        return cls(
            task_id=str(data["task_id"]),
            step_index=int(data.get("step_index", 0)),
            provider_id=str(data["provider_id"]),
            completed_steps=[str(x) for x in data.get("completed_steps", [])],
            remaining_steps=[str(x) for x in data.get("remaining_steps", [])],
            touched_files=[str(x) for x in data.get("touched_files", [])],
            file_checksums={str(k): str(v) for k, v in (data.get("file_checksums") or {}).items()},
            summary=redact_text(str(data.get("summary", ""))),
            created_at=str(data.get("created_at") or utc_now_iso()),
        )


@dataclass(slots=True)
class VerificationCheckResult:
    """Tek bir doğrulama kontrolünün sonucu."""

    name: str
    passed: bool
    detail: str = ""


@dataclass(slots=True)
class VerificationSummary:
    """Görev sonu doğrulama kontrollerinin toplu sonucu."""

    passed: bool
    checks: list[VerificationCheckResult] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(redact_object(asdict(self)))


@dataclass(slots=True)
class TaskResultReport:
    """Görev tamamlandığında veya durdurulduğunda üretilen sonuç raporu."""

    task_id: str
    status: TaskStatus
    goal: str
    final_provider: str | None
    provider_attempts: list[dict[str, Any]] = field(default_factory=list)
    handoff_count: int = 0
    completed_steps: list[str] = field(default_factory=list)
    remaining_steps: list[str] = field(default_factory=list)
    touched_files: list[str] = field(default_factory=list)
    verification: VerificationSummary | None = None
    failure_category: ErrorCategory | None = None
    failure_reason: str | None = None
    created_at: str = field(default_factory=utc_now_iso)
    finished_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["status"] = str(self.status)
        if self.failure_category is not None:
            payload["failure_category"] = str(self.failure_category)
        return dict(redact_object(payload))

    def to_markdown(self) -> str:
        """Sonuç raporunu okunabilir Türkçe Markdown olarak biçimlendirir."""
        lines = [
            f"# Görev Sonuç Raporu — {self.task_id}",
            "",
            f"- **Durum:** `{self.status}`",
            f"- **Hedef:** {redact_text(self.goal)}",
            f"- **Son Sağlayıcı:** `{self.final_provider or 'Yok'}`",
            f"- **Handoff Sayısı:** {self.handoff_count}",
            f"- **Başlangıç:** {self.created_at}",
            f"- **Bitiş:** {self.finished_at}",
        ]
        if self.failure_category is not None:
            lines.append(f"- **Hata Kategorisi:** `{self.failure_category}`")
        if self.failure_reason:
            lines.append(f"- **Hata Nedeni:** {redact_text(self.failure_reason)}")
        lines.extend(["", "## Tamamlanan Adımlar"])
        if self.completed_steps:
            lines.extend(f"- {step}" for step in self.completed_steps)
        else:
            lines.append("- Yok")
        lines.extend(["", "## Kalan Adımlar"])
        if self.remaining_steps:
            lines.extend(f"- {step}" for step in self.remaining_steps)
        else:
            lines.append("- Yok")
        lines.extend(["", "## Etkilenen Dosyalar"])
        if self.touched_files:
            lines.extend(f"- `{path}`" for path in self.touched_files)
        else:
            lines.append("- Yok")
        if self.verification is not None:
            lines.extend(
                [
                    "",
                    "## Doğrulama Sonucu",
                    f"- **Geçti mi:** `{self.verification.passed}`",
                    f"- **Özet:** {redact_text(self.verification.summary)}",
                ]
            )
            for chk in self.verification.checks:
                lines.append(
                    f"  - `{chk.name}`: {'GEÇTİ' if chk.passed else 'KALDI'} — {redact_text(chk.detail)}"
                )
        lines.extend(["", "## Sağlayıcı Denemeleri"])
        for attempt in self.provider_attempts:
            lines.append(
                f"- `{attempt.get('provider_id')}` | sonuç=`{attempt.get('outcome')}` | kategori=`{attempt.get('error_category', '-')}`"
            )
        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Master Architecture V2 Data Models & Central Permission Standard (Phase 3.1)
# ---------------------------------------------------------------------------

from collections.abc import Mapping
from types import MappingProxyType

MAX_TASK_ATTEMPTS_CAP = 7


def _require_strict_int(value: Any, field_name: str) -> int:
    """bool, float ve str değerlerini reddederek yalnızca gerçek int kabul eder."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} gerçek bir tam sayı (int) olmalıdır, alınan: {type(value).__name__}")
    return value


def _freeze_value(value: Any) -> Any:
    """İç içe dict ve list yapılarını değişmez (MappingProxyType / tuple) hale getirir."""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(v) for v in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_value(v) for v in value)
    return value


def _unfreeze_value(value: Any) -> Any:
    """Değişmez yapıları JSON serileştirmeye uygun dict/list biçimine dönüştürür."""
    if isinstance(value, Mapping):
        return {k: _unfreeze_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_unfreeze_value(v) for v in value]
    if isinstance(value, frozenset):
        return [_unfreeze_value(v) for v in value]
    return value


class PermissionLevel(StrEnum):
    """Merkezi izin standardı (deny-by-default; yalnızca bu 4 seviye geçerlidir)."""

    READ_ONLY = "read_only"
    WORKSPACE_WRITE = "workspace_write"
    SUBPROCESS_BOUNDED = "subprocess_bounded"
    NETWORK_READONLY = "network_readonly"


class RuntimeMode(StrEnum):
    """Çalışma zamanı ortam modu (canlı modlarda güvenlik kapıları fail-closed zorunludur)."""

    TEST = "test"
    STAGING = "staging"
    PRODUCTION = "production"


LIVE_RUNTIME_MODES: frozenset[RuntimeMode] = frozenset({RuntimeMode.STAGING, RuntimeMode.PRODUCTION})


def validate_runtime_mode(value: RuntimeMode | str) -> RuntimeMode:
    """Yalnızca geçerli çalışma zamanı modlarını (test/staging/production) kabul eder."""
    if isinstance(value, RuntimeMode):
        return value
    if not isinstance(value, str):
        raise ValueError(f"Geçersiz runtime_mode: {value!r}")
    cleaned = value.strip().lower()
    for mode in RuntimeMode:
        if mode.value == cleaned:
            return mode
    raise ValueError(f"Geçersiz runtime_mode (fail-closed): {value!r}")


ALLOWED_PERMISSIONS: frozenset[str] = frozenset(p.value for p in PermissionLevel)
_VALID_RISK_LEVELS: frozenset[str] = frozenset({"low", "medium", "high"})
_VALID_APPROVAL_STATUSES: frozenset[str] = frozenset(
    {"quarantined", "pending_approval", "approved", "rejected", "deprecated", "revoked"}
)


def validate_permission(value: PermissionLevel | str) -> PermissionLevel:
    """Yalnızca merkezi 4 izin seviyesini kabul eder; diğer tüm değerleri reddeder."""
    if isinstance(value, PermissionLevel):
        return value
    if not isinstance(value, str) or value not in ALLOWED_PERMISSIONS:
        raise ValueError(f"Geçersiz izin seviyesi (deny-by-default): {value!r}")
    return PermissionLevel(value)


@dataclass(frozen=True)
class TaskProfile:
    """Görev sınıflandırma ve dinamik bağlam bütçesi modeli."""

    task_type: str
    risk_level: str = "low"
    context_budget: int = 2048

    def __post_init__(self) -> None:
        if not self.task_type or not self.task_type.strip():
            raise ValueError("TaskProfile.task_type boş olamaz.")
        if self.risk_level not in _VALID_RISK_LEVELS:
            raise ValueError(f"Geçersiz risk_level: {self.risk_level!r}")
        budget_val = _require_strict_int(self.context_budget, "TaskProfile.context_budget")
        if budget_val <= 0:
            raise ValueError("TaskProfile.context_budget pozitif olmalıdır.")

    def to_dict(self) -> dict[str, Any]:
        return dict(redact_object(asdict(self)))


@dataclass(frozen=True)
class SkillManifest:
    """SHA-256 doğrulamalı ve izin sınırlı beceri (skill) bildirimi."""

    name: str
    version: str
    sha256: str
    permissions: tuple[PermissionLevel, ...] = (PermissionLevel.READ_ONLY,)
    allowed_tools: tuple[str, ...] = ()
    approval_status: str = "quarantined"

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ValueError("SkillManifest.name boş olamaz.")
        if not self.version or not self.version.strip():
            raise ValueError("SkillManifest.version boş olamaz.")
        if len(self.sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in self.sha256):
            raise ValueError("SkillManifest.sha256 64 karakterlik geçerli hex SHA-256 olmalıdır.")
        validated = tuple(validate_permission(p) for p in self.permissions)
        object.__setattr__(self, "permissions", validated)
        if self.approval_status not in _VALID_APPROVAL_STATUSES:
            raise ValueError(f"Geçersiz approval_status: {self.approval_status!r}")

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "name": self.name,
                    "version": self.version,
                    "sha256": self.sha256,
                    "permissions": [p.value for p in self.permissions],
                    "allowed_tools": list(self.allowed_tools),
                    "approval_status": self.approval_status,
                }
            )
        )


@dataclass(frozen=True)
class AgentSpec:
    """Sağlayıcıdan bağımsız uzman ajan tanımı ve ortak bütçe payı."""

    agent_id: str
    role: str
    read_only: bool = True
    allowed_tools: tuple[str, ...] = ()
    max_attempts_share: int = 1
    output_schema: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not self.agent_id or not self.agent_id.strip():
            raise ValueError("AgentSpec.agent_id boş olamaz.")
        if not self.role or not self.role.strip():
            raise ValueError("AgentSpec.role boş olamaz.")
        share_val = _require_strict_int(self.max_attempts_share, "AgentSpec.max_attempts_share")
        if not (1 <= share_val <= MAX_TASK_ATTEMPTS_CAP):
            raise ValueError(
                f"AgentSpec.max_attempts_share 1..{MAX_TASK_ATTEMPTS_CAP} aralığında olmalıdır."
            )
        if not isinstance(self.output_schema, Mapping):
            raise TypeError("AgentSpec.output_schema bir sözlük/Mapping olmalıdır.")
        object.__setattr__(self, "output_schema", _freeze_value(self.output_schema))

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "agent_id": self.agent_id,
                    "role": self.role,
                    "read_only": self.read_only,
                    "allowed_tools": list(self.allowed_tools),
                    "max_attempts_share": self.max_attempts_share,
                    "output_schema": _unfreeze_value(self.output_schema),
                }
            )
        )


@dataclass(frozen=True)
class ToolSpec:
    """İzin seviyeli araç kayıt tanımı."""

    name: str
    permission_level: PermissionLevel = PermissionLevel.READ_ONLY
    requires_approval: bool = False

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ValueError("ToolSpec.name boş olamaz.")
        validated = validate_permission(self.permission_level)
        object.__setattr__(self, "permission_level", validated)

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "name": self.name,
                    "permission_level": self.permission_level.value,
                    "requires_approval": self.requires_approval,
                }
            )
        )


@dataclass(frozen=True)
class ExperienceRecord:
    """Görev deneyimi ve yansıma (reflection) kaydı."""

    experience_id: str
    task_id: str
    error_category: str
    root_cause: str
    lesson: str
    verified_by_human: bool = False
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        for field_name in ("experience_id", "task_id", "error_category", "root_cause", "lesson"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"ExperienceRecord.{field_name} boş olamaz.")

    def to_dict(self) -> dict[str, Any]:
        return dict(redact_object(asdict(self)))

