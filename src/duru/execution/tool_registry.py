"""Faz 3.4.5 — Tool Registry & Permission Enforcement (`duru.execution.tool_registry`).

Amaç:
    Sağlayıcıdan bağımsız, merkezi, deterministik, deny-by-default ve fail-closed
    çalışan Tool Registry ile gerçek araç çağrısı öncesi izin denetimini sağlamak.

    Mevcut `ControlledWorkspaceToolExecutor` ve `ManagedSubprocessRunner`
    bileşenlerini yeniden kullanır; ikinci bir yürütme motoru oluşturmaz.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from duru.core.errors import BudgetExhaustedError, DuruError, LeaseLostError, WorkspaceBoundaryError
from duru.core.models import PermissionLevel, validate_permission
from duru.execution.tool_executor import ControlledWorkspaceToolExecutor
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import (
    merge_protected_paths,
    normalize_path,
    paths_overlap,
    validate_workspace_subpath,
    workspace_key_for,
)
from duru.governance.redaction import redact_object, redact_text
from duru.governance.skill_security_gate import SECURITY_POLICY_VERSION

_TOOL_ID_RE = re.compile(r"^[a-z][a-z0-9_.:-]{1,63}$")
_SHELL_INJECTION_RE = re.compile(r"[;&|`$><\r\n]")
_SENSITIVE_FILE_RE = re.compile(r"(?:\.env|id_rsa|credentials|secrets?\.json|shadow|sam)$", re.IGNORECASE)
_ALLOWED_SUBPROCESS_BINS: frozenset[str] = frozenset({"python", "pytest", "git"})
MAX_ARG_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 256 * 1024


class ToolRegistryError(DuruError):
    """Tool Registry kayıt veya doğrulama hatası."""


class ToolPermissionError(DuruError):
    """Araç yetki veya güvenlik sınırı ihlali."""


ToolHandler = Callable[[dict[str, Any], "ToolCallContext"], Any]


@dataclass(frozen=True)
class RegisteredToolSpec:
    """Genişletilmiş, değişmez Tool sözleşmesi (mevcut `ToolSpec` ile uyumlu)."""

    tool_id: str
    name: str
    description: str
    version: str
    permission_level: PermissionLevel
    required_args: tuple[str, ...] = ()
    allowed_args: tuple[str, ...] = ()
    requires_approval: bool = False
    workspace_scoped: bool = True
    timeout_seconds: float = 30.0
    side_effects: str = "none"
    provider_compatibility: tuple[str, ...] = ("antigravity_g082", "nvidia_nim", "ollama_local")
    enabled: bool = True
    audit_required: bool = True
    handler: ToolHandler | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.tool_id, str) or not _TOOL_ID_RE.match(self.tool_id):
            raise ToolRegistryError(f"Geçersiz tool_id: {self.tool_id!r}")
        if not self.name.strip() or not self.description.strip():
            raise ToolRegistryError("Tool name ve description boş olamaz.")
        validate_permission(self.permission_level)
        if self.timeout_seconds <= 0:
            raise ToolRegistryError("timeout_seconds pozitif olmalıdır.")


@dataclass(frozen=True)
class ToolCallContext:
    """Tek bir araç çağrısının güvenilir yürütme bağlamı."""

    task_id: str
    workspace_path: str
    workspace_key: str
    project_id: str | None
    granted_permissions: frozenset[PermissionLevel]
    provider_id: str = "ollama_local"
    user_approved: bool = False
    approval_ref: str | None = None
    skill_id: str | None = None
    skill_version: str | None = None
    policy_version: str = SECURITY_POLICY_VERSION
    now_epoch: float | None = None
    protected_paths: tuple[Path, ...] = ()
    allowed_network_hosts: frozenset[str] = frozenset()


@dataclass(frozen=True)
class ToolAuthorizationResult:
    """Tek bir araç çağrısına bağlı, yeniden kullanılamayan yetki kararı."""

    auth_id: str
    task_id: str
    workspace_key: str
    project_id: str | None
    tool_id: str
    tool_version: str | None
    requested_permission: str | None
    effective_permissions: tuple[str, ...]
    skill_id: str | None
    skill_version: str | None
    approval_ref: str | None
    policy_version: str
    allowed: bool
    decision: str  # "ALLOWED" | "DENIED" | "NEEDS_APPROVAL" | "SAFE_HALT"
    rationale: str
    missing_requirements: tuple[str, ...]
    violations: tuple[str, ...]
    audit_ref: str
    call_fingerprint: str


def _compute_call_fingerprint(
    task_id: str,
    tool_id: str,
    args: dict[str, Any],
    policy_version: str,
    *,
    provider_id: str = "",
    workspace_key: str = "",
) -> str:
    canonical = json.dumps(
        {
            "task_id": task_id,
            "tool_id": tool_id,
            "args": args,
            "policy_version": policy_version,
            "provider_id": provider_id,
            "workspace_key": workspace_key,
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ToolRegistry:
    """Merkezi, deny-by-default araç kayıt defteri (kayıt tek başına yürütme yetkisi değildir)."""

    def __init__(self, *, audit_logger: AuditLogger | None = None) -> None:
        self._tools: dict[str, RegisteredToolSpec] = {}
        self._audit = audit_logger

    def _log(self, event: str, details: dict[str, Any]) -> None:
        if self._audit is not None:
            self._audit.log(event, details=dict(redact_object(details)))

    def register_tool(self, spec: RegisteredToolSpec, *, trusted_registrar: bool = True) -> None:
        if not trusted_registrar:
            self._log("tool_registration_rejected", {"tool_id": spec.tool_id, "reason": "untrusted_registrar"})
            raise ToolRegistryError("Model veya Skill güvenilir araç kaydı oluşturamaz.")
        if spec.tool_id in self._tools:
            raise ToolRegistryError(f"Yinelenen tool_id: {spec.tool_id!r}")
        self._tools[spec.tool_id] = spec
        self._log("tool_registered", {"tool_id": spec.tool_id, "permission": spec.permission_level.value})

    def set_enabled(self, tool_id: str, enabled: bool) -> None:
        if tool_id not in self._tools:
            raise ToolRegistryError(f"Kayıtlı araç bulunamadı: {tool_id!r}")
        old = self._tools[tool_id]
        self._tools[tool_id] = RegisteredToolSpec(
            tool_id=old.tool_id,
            name=old.name,
            description=old.description,
            version=old.version,
            permission_level=old.permission_level,
            required_args=old.required_args,
            allowed_args=old.allowed_args,
            requires_approval=old.requires_approval,
            workspace_scoped=old.workspace_scoped,
            timeout_seconds=old.timeout_seconds,
            side_effects=old.side_effects,
            provider_compatibility=old.provider_compatibility,
            enabled=enabled,
            audit_required=old.audit_required,
            handler=old.handler,
        )

    def get(self, tool_id: str) -> RegisteredToolSpec | None:
        return self._tools.get(tool_id)

    def list_tools(
        self,
        *,
        permission_level: PermissionLevel | None = None,
        enabled_only: bool = True,
        provider_id: str | None = None,
    ) -> list[RegisteredToolSpec]:
        out = list(self._tools.values())
        if enabled_only:
            out = [t for t in out if t.enabled]
        if permission_level is not None:
            out = [t for t in out if t.permission_level == permission_level]
        if provider_id is not None:
            out = [t for t in out if provider_id in t.provider_compatibility]
        out.sort(key=lambda t: t.tool_id)
        return out

    def list_for_skill(self, allowed_tools: tuple[str, ...]) -> list[RegisteredToolSpec]:
        allowed_set = set(allowed_tools)
        return [t for t in self.list_tools(enabled_only=True) if t.tool_id in allowed_set]


class ToolPermissionEnforcer:
    """Her gerçek araç çağrısı öncesinde deny-by-default, atomik ve tek kullanımlık yetki denetimi uygular."""

    def __init__(
        self,
        registry: ToolRegistry,
        *,
        audit_logger: AuditLogger | None = None,
        current_policy_version: str = SECURITY_POLICY_VERSION,
        require_approval_ref: bool = False,
        require_protected_paths: bool = False,
        approval_verifier: Callable[[ToolCallContext, RegisteredToolSpec], bool] | None = None,
    ) -> None:
        self._registry = registry
        self._audit = audit_logger
        self._policy_version = current_policy_version
        self._require_approval_ref = require_approval_ref
        self._require_protected_paths = require_protected_paths
        self._approval_verifier = approval_verifier
        self._auth_lock = threading.Lock()
        self._used_auth_ids: set[str] = set()
        self._issued_auths: dict[str, tuple[ToolAuthorizationResult, str]] = {}

    def _log(self, event: str, details: dict[str, Any]) -> str:
        ref = f"tool-audit-{uuid.uuid4().hex[:10]}"
        if self._audit is not None:
            self._audit.log(event, details=dict(redact_object({"audit_ref": ref, **details})))
        return ref

    def _validate_path_arg(
        self,
        rel_path: Any,
        ctx: ToolCallContext,
        *,
        is_write: bool,
        allow_dot: bool = False,
    ) -> list[str]:
        errs: list[str] = []
        if not isinstance(rel_path, str) or not rel_path.strip():
            return ["invalid_path_empty"]
        cleaned = rel_path.strip()
        parts = cleaned.replace("\\", "/").split("/")
        if ".." in parts or cleaned.startswith(("/", "\\", "\\\\")) or ":" in cleaned:
            return ["path_traversal_or_absolute_rejected"]
        if not allow_dot and cleaned in {".", "./"}:
            return ["invalid_path_dot_rejected"]
        ws_root = Path(ctx.workspace_path).resolve()
        target = ws_root / cleaned
        if target.is_symlink():
            errs.append("symlink_rejected")
        try:
            validated = validate_workspace_subpath(ws_root, cleaned)
            resolved = validated.resolve()
            if not resolved.is_relative_to(ws_root):
                errs.append("workspace_escape_rejected")
            if self._require_protected_paths and not ctx.protected_paths:
                errs.append("missing_protected_paths_fail_closed")
            effective_protected = merge_protected_paths(ctx.protected_paths, include_defaults=True)
            for prot in effective_protected:
                pr = prot.resolve()
                if resolved == pr or resolved.is_relative_to(pr):
                    errs.append("protected_path_violation")
        except WorkspaceBoundaryError:
            errs.append("workspace_escape_or_symlink_rejected")
        except OSError:
            errs.append("path_resolution_error")
        if not is_write and _SENSITIVE_FILE_RE.search(cleaned):
            errs.append("sensitive_file_access_blocked")
        return errs

    def _validate_subprocess_args(self, args: dict[str, Any]) -> list[str]:
        cmd = args.get("command")
        if not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd):
            return ["invalid_subprocess_command"]
        binary = Path(cmd[0]).stem.lower()
        if binary not in _ALLOWED_SUBPROCESS_BINS:
            return [f"forbidden_subprocess_binary:{binary}"]
        for token in cmd[1:]:
            if _SHELL_INJECTION_RE.search(token):
                return ["shell_injection_detected"]
        return []

    def _validate_network_args(self, args: dict[str, Any], ctx: ToolCallContext) -> list[str]:
        url = args.get("url")
        if not isinstance(url, str) or not url.strip():
            return ["invalid_url"]
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return ["forbidden_protocol"]
        host = (parsed.hostname or "").lower()
        if not host:
            return ["missing_host"]
        if host in ("localhost", "127.0.0.1", "::1"):
            return ["private_network_blocked"]
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return ["private_network_blocked"]
        except ValueError:
            pass
        if ctx.allowed_network_hosts and host not in ctx.allowed_network_hosts:
            return [f"forbidden_network_host:{host}"]
        if redact_text(url) != url:
            return ["secret_in_url_blocked"]
        return []

    def _validate_approval(
        self,
        spec: RegisteredToolSpec,
        ctx: ToolCallContext,
        *,
        approval_authority: Any = None,
        approval_verifier: Callable[[ToolCallContext, RegisteredToolSpec], bool] | None = None,
    ) -> tuple[list[str], list[str]]:
        """Kullanıcı onayı ve approval_ref doğrulaması (fail-closed)."""
        missing: list[str] = []
        violations: list[str] = []
        verifier = approval_verifier or self._approval_verifier

        if ctx.approval_ref is not None:
            if not isinstance(ctx.approval_ref, str) or not ctx.approval_ref.strip():
                violations.append("invalid_approval_ref")
            elif approval_authority is not None:
                revoked = getattr(approval_authority, "_revoked_approvals", ())
                if ctx.approval_ref in revoked:
                    violations.append("revoked_approval_ref")

        if spec.requires_approval:
            if not ctx.user_approved:
                missing.append("user_approval_required")
            else:
                if (self._require_approval_ref or approval_authority is not None) and (
                    not isinstance(ctx.approval_ref, str) or not ctx.approval_ref.strip()
                ):
                    violations.append("missing_approval_ref")
                if verifier is not None:
                    try:
                        if not verifier(ctx, spec):
                            violations.append("invalid_user_approval")
                    except Exception:  # noqa: BLE001 — fail-closed
                        violations.append("approval_verifier_error")

        return missing, violations

    def _validate_skill_binding(
        self,
        tool_id: str,
        spec: RegisteredToolSpec,
        ctx: ToolCallContext,
        *,
        skill_registry: Any = None,
        approval_authority: Any = None,
    ) -> tuple[set[PermissionLevel], list[str]]:
        """Skill varlığı, iptal (revocation), izin kesişimi ve approval_ref doğrulaması."""
        violations: list[str] = []
        effective_perms = set(ctx.granted_permissions)
        if ctx.skill_id is None:
            return effective_perms, violations

        if skill_registry is None:
            violations.append("skill_registry_required")
            return set(), violations

        avail = skill_registry.check_availability(
            ctx.skill_id,
            ctx.skill_version,
            now_epoch=ctx.now_epoch,
            current_policy_version=self._policy_version,
        )
        if not avail.available:
            violations.append(f"skill_unavailable:{','.join(avail.reasons)}")
            return set(), violations

        entry = skill_registry.get_by_id_version(ctx.skill_id, avail.version)
        if entry is None:
            violations.append("skill_entry_missing")
            return set(), violations

        if ctx.approval_ref is not None:
            rec = getattr(entry, "approval_record", None)
            if rec is None or getattr(rec, "approval_id", None) != ctx.approval_ref:
                violations.append("stale_approval_ref")

        if approval_authority is not None:
            rec = getattr(entry, "approval_record", None)
            if rec is None:
                violations.append("skill_approval_record_missing")
            else:
                ok_rec, reason_rec = approval_authority.verify_user_approval_record(
                    rec,
                    current_policy_version=self._policy_version,
                    now_epoch=ctx.now_epoch,
                )
                if not ok_rec:
                    violations.append(f"invalid_skill_approval:{reason_rec}")

        effective_perms &= set(entry.approved_permissions)
        if tool_id not in entry.allowed_tools:
            violations.append(f"tool_not_in_skill_scope:{tool_id}")
        return effective_perms, violations

    def authorize(
        self,
        tool_id: str,
        args: dict[str, Any],
        ctx: ToolCallContext,
        *,
        skill_registry: Any = None,
        approval_authority: Any = None,
        approval_verifier: Callable[[ToolCallContext, RegisteredToolSpec], bool] | None = None,
    ) -> ToolAuthorizationResult:
        fp = _compute_call_fingerprint(
            ctx.task_id,
            tool_id,
            args if isinstance(args, dict) else {},
            self._policy_version,
            provider_id=ctx.provider_id,
            workspace_key=ctx.workspace_key,
        )
        try:
            violations: list[str] = []
            missing: list[str] = []

            # 1 & 2: Kayıtlı ve etkin araç kontrolü
            spec = self._registry.get(tool_id)
            if spec is None:
                ref = self._log(
                    "tool_call_denied",
                    {"task_id": ctx.task_id, "tool_id": tool_id, "provider_id": ctx.provider_id, "reason": "unregistered_tool"},
                )
                return ToolAuthorizationResult(
                    f"auth-{uuid.uuid4().hex[:8]}", ctx.task_id, ctx.workspace_key, ctx.project_id,
                    tool_id, None, None, (), ctx.skill_id, ctx.skill_version, ctx.approval_ref,
                    self._policy_version, False, "DENIED", "Kayıt dışı araç reddedildi.", (), ("unregistered_tool",), ref, fp,
                )
            if not spec.enabled:
                violations.append("tool_disabled")

            # 2b: Provider compatibility kontrolü
            if not isinstance(ctx.provider_id, str) or not ctx.provider_id.strip() or ctx.provider_id not in spec.provider_compatibility:
                violations.append(f"provider_not_compatible:{ctx.provider_id}")

            # 3: Girdi boyutu ve argüman sözleşmesi
            if not isinstance(args, dict):
                violations.append("invalid_args_type")
            else:
                raw_size = len(json.dumps(args, default=str).encode("utf-8"))
                if raw_size > MAX_ARG_BYTES:
                    violations.append("args_size_exceeded")
                for req in spec.required_args:
                    if req not in args:
                        missing.append(f"missing_arg:{req}")
                if spec.allowed_args:
                    unknown = set(args.keys()) - set(spec.allowed_args) - set(spec.required_args)
                    if unknown:
                        violations.append(f"unknown_args:{','.join(sorted(unknown))}")

            # 4 & 5: Görev, workspace ve politika sürümü doğrulaması
            if not ctx.task_id or not ctx.task_id.strip():
                violations.append("invalid_task_id")
            if not ctx.workspace_path or not str(ctx.workspace_path).strip():
                violations.append("invalid_workspace_path")
                real_ws_key = ""
            else:
                real_ws_key = workspace_key_for(normalize_path(ctx.workspace_path))
                if ctx.workspace_key != real_ws_key:
                    violations.append("workspace_key_mismatch")
            if ctx.policy_version != self._policy_version:
                violations.append("policy_version_mismatch")

            # 6: Yetki kesişimi (Görev ∩ Skill ∩ Araç)
            effective_perms, skill_violations = self._validate_skill_binding(
                tool_id,
                spec,
                ctx,
                skill_registry=skill_registry,
                approval_authority=approval_authority,
            )
            violations.extend(skill_violations)

            if spec.permission_level not in effective_perms:
                violations.append(f"permission_denied:{spec.permission_level.value}")

            # 7: Kategori bazlı güvenlik kontrolleri (path, subdir, protected_paths, subprocess, network)
            if isinstance(args, dict):
                if spec.permission_level == PermissionLevel.READ_ONLY:
                    if "path" in args:
                        violations.extend(self._validate_path_arg(args["path"], ctx, is_write=False, allow_dot=False))
                    if "subdir" in args:
                        violations.extend(self._validate_path_arg(args["subdir"], ctx, is_write=False, allow_dot=True))
                    elif spec.workspace_scoped and tool_id == "list_files":
                        violations.extend(self._validate_path_arg(".", ctx, is_write=False, allow_dot=True))
                elif spec.permission_level == PermissionLevel.WORKSPACE_WRITE:
                    if "path" in args:
                        violations.extend(self._validate_path_arg(args["path"], ctx, is_write=True, allow_dot=False))
                    if "subdir" in args:
                        violations.extend(self._validate_path_arg(args["subdir"], ctx, is_write=True, allow_dot=True))
                    if spec.workspace_scoped and "path" not in args and "subdir" not in args:
                        violations.extend(self._validate_path_arg(".", ctx, is_write=True, allow_dot=True))
                elif spec.permission_level == PermissionLevel.SUBPROCESS_BOUNDED:
                    if "command" in args:
                        violations.extend(self._validate_subprocess_args(args))
                    if spec.workspace_scoped:
                        violations.extend(self._validate_path_arg(".", ctx, is_write=False, allow_dot=True))
                elif spec.permission_level == PermissionLevel.NETWORK_READONLY:
                    violations.extend(self._validate_network_args(args, ctx))

            # 8: Kullanıcı onayı ve approval_ref kontrolü
            appr_missing, appr_violations = self._validate_approval(
                spec,
                ctx,
                approval_authority=approval_authority,
                approval_verifier=approval_verifier,
            )
            missing.extend(appr_missing)
            violations.extend(appr_violations)

            allowed = (not violations) and (not missing)
            decision = "ALLOWED" if allowed else ("NEEDS_APPROVAL" if (not violations and missing == ["user_approval_required"]) else "DENIED")
            ref = self._log(
                "tool_authorized" if allowed else "tool_call_denied",
                {
                    "task_id": ctx.task_id,
                    "tool_id": tool_id,
                    "provider_id": ctx.provider_id,
                    "decision": decision,
                    "violations": violations,
                },
            )
            result = ToolAuthorizationResult(
                auth_id=f"auth-{uuid.uuid4().hex[:10]}",
                task_id=ctx.task_id,
                workspace_key=real_ws_key,
                project_id=ctx.project_id,
                tool_id=tool_id,
                tool_version=spec.version,
                requested_permission=spec.permission_level.value,
                effective_permissions=tuple(sorted(p.value for p in effective_perms)),
                skill_id=ctx.skill_id,
                skill_version=ctx.skill_version,
                approval_ref=ctx.approval_ref,
                policy_version=self._policy_version,
                allowed=allowed,
                decision=decision,
                rationale="Yetki doğrulandı." if allowed else "Yetki veya güvenlik sınırı karşılanmadı.",
                missing_requirements=tuple(missing),
                violations=tuple(violations),
                audit_ref=ref,
                call_fingerprint=fp,
            )
            if allowed:
                with self._auth_lock:
                    self._issued_auths[result.auth_id] = (result, fp)
            return result
        except Exception as exc:  # noqa: BLE001 — fail-closed
            ref = self._log(
                "tool_auth_fail_closed",
                {"task_id": ctx.task_id, "tool_id": tool_id, "provider_id": ctx.provider_id, "error": str(exc)},
            )
            return ToolAuthorizationResult(
                f"auth-{uuid.uuid4().hex[:8]}", ctx.task_id, ctx.workspace_key, ctx.project_id,
                tool_id, None, None, (), ctx.skill_id, ctx.skill_version, ctx.approval_ref,
                self._policy_version, False, "SAFE_HALT", f"Fail-closed: {redact_text(str(exc))}", (), ("fail_closed",), ref, fp,
            )

    def execute_authorized(
        self,
        auth: ToolAuthorizationResult,
        args: dict[str, Any],
        ctx: ToolCallContext,
        *,
        skill_registry: Any = None,
        approval_authority: Any = None,
        approval_verifier: Callable[[ToolCallContext, RegisteredToolSpec], bool] | None = None,
        action_override: ToolHandler | None = None,
    ) -> dict[str, Any]:
        """Tek kullanımlık authorization kararını atomik olarak tüketir ve yalnızca geçerliyse yürütür."""
        try:
            with self._auth_lock:
                if not isinstance(auth, ToolAuthorizationResult) or not auth.allowed:
                    return {"ok": False, "auth": auth, "output": None, "error": "authorization_not_allowed"}

                if auth.auth_id in self._used_auth_ids:
                    self._log(
                        "tool_auth_replay_rejected",
                        {"task_id": ctx.task_id, "tool_id": auth.tool_id, "auth_id": auth.auth_id},
                    )
                    return {"ok": False, "auth": auth, "output": None, "error": "auth_id_already_used"}

                issued = self._issued_auths.get(auth.auth_id)
                if issued is None:
                    self._log(
                        "tool_auth_forged_rejected",
                        {"task_id": ctx.task_id, "tool_id": auth.tool_id, "auth_id": auth.auth_id},
                    )
                    return {"ok": False, "auth": auth, "output": None, "error": "unknown_or_forged_auth_id"}

                issued_auth, issued_fp = issued
                expected_fp = _compute_call_fingerprint(
                    ctx.task_id,
                    auth.tool_id,
                    args if isinstance(args, dict) else {},
                    self._policy_version,
                    provider_id=ctx.provider_id,
                    workspace_key=ctx.workspace_key,
                )
                if (
                    expected_fp != auth.call_fingerprint
                    or expected_fp != issued_fp
                    or ctx.task_id != issued_auth.task_id
                    or ctx.workspace_key != issued_auth.workspace_key
                ):
                    self._log(
                        "tool_auth_context_mismatch",
                        {"task_id": ctx.task_id, "tool_id": auth.tool_id, "auth_id": auth.auth_id},
                    )
                    return {"ok": False, "auth": auth, "output": None, "error": "auth_context_mismatch"}

                spec = self._registry.get(auth.tool_id)
                if spec is None or not spec.enabled or ctx.provider_id not in spec.provider_compatibility:
                    return {"ok": False, "auth": auth, "output": None, "error": "tool_unavailable_after_auth"}

                # Yürütme anında canlı Skill iptal / kapsam yeniden doğrulaması
                if ctx.skill_id is not None:
                    eff_perms, sk_viols = self._validate_skill_binding(
                        auth.tool_id,
                        spec,
                        ctx,
                        skill_registry=skill_registry,
                        approval_authority=approval_authority,
                    )
                    if sk_viols or spec.permission_level not in eff_perms:
                        self._issued_auths.pop(auth.auth_id, None)
                        self._used_auth_ids.add(auth.auth_id)
                        self._log(
                            "tool_auth_revoked_skill_rejected",
                            {
                                "task_id": ctx.task_id,
                                "tool_id": auth.tool_id,
                                "auth_id": auth.auth_id,
                                "violations": sk_viols,
                            },
                        )
                        return {"ok": False, "auth": auth, "output": None, "error": "skill_revoked_or_invalid"}

                # Yürütme anında onay yeniden doğrulaması
                appr_missing, appr_viols = self._validate_approval(
                    spec,
                    ctx,
                    approval_authority=approval_authority,
                    approval_verifier=approval_verifier,
                )
                if appr_missing or appr_viols:
                    self._issued_auths.pop(auth.auth_id, None)
                    self._used_auth_ids.add(auth.auth_id)
                    return {"ok": False, "auth": auth, "output": None, "error": "approval_invalid_or_revoked"}

                handler = spec.handler if spec.handler is not None else action_override
                if handler is None:
                    return {"ok": False, "auth": auth, "output": None, "error": "handler_not_configured"}

                # Atomik tek kullanımlık tüketim (kilit bırakılmadan önce)
                self._used_auth_ids.add(auth.auth_id)
                self._issued_auths.pop(auth.auth_id, None)

            raw_out = handler(args, ctx)
            out_str = json.dumps(raw_out, default=str, ensure_ascii=False)
            if len(out_str.encode("utf-8")) > MAX_OUTPUT_BYTES:
                self._log("tool_output_oversized", {"task_id": ctx.task_id, "tool_id": auth.tool_id})
                return {"ok": False, "auth": auth, "output": None, "error": "output_size_exceeded"}

            redacted_out = redact_object(raw_out)
            self._log(
                "tool_executed",
                {"task_id": ctx.task_id, "tool_id": auth.tool_id, "provider_id": ctx.provider_id, "auth_id": auth.auth_id},
            )
            return {"ok": True, "auth": auth, "output": redacted_out}
        except (BudgetExhaustedError, LeaseLostError):
            raise
        except Exception as exc:  # noqa: BLE001 — fail-closed
            self._log(
                "tool_execution_fail_closed",
                {"task_id": ctx.task_id, "tool_id": getattr(auth, "tool_id", "unknown"), "error": str(exc)},
            )
            return {
                "ok": False,
                "auth": auth,
                "output": None,
                "error": f"fail_closed:{redact_text(str(exc))}",
            }

    def invoke(
        self,
        tool_id: str,
        args: dict[str, Any],
        ctx: ToolCallContext,
        *,
        skill_registry: Any = None,
        approval_authority: Any = None,
        approval_verifier: Callable[[ToolCallContext, RegisteredToolSpec], bool] | None = None,
    ) -> dict[str, Any]:
        """Önce authorize() çalıştırır; izin yoksa yürütücüyü HİÇ çağırmaz (0 yan etki)."""
        auth = self.authorize(
            tool_id,
            args,
            ctx,
            skill_registry=skill_registry,
            approval_authority=approval_authority,
            approval_verifier=approval_verifier,
        )
        if not auth.allowed:
            return {"ok": False, "auth": auth, "output": None}
        return self.execute_authorized(
            auth,
            args,
            ctx,
            skill_registry=skill_registry,
            approval_authority=approval_authority,
            approval_verifier=approval_verifier,
        )


def build_workspace_tool_registry(
    executor: ControlledWorkspaceToolExecutor,
    *,
    audit_logger: AuditLogger | None = None,
    provider_compatibility: tuple[str, ...] = ("antigravity_g082", "nvidia_nim", "ollama_local"),
) -> ToolRegistry:
    """Mevcut `ControlledWorkspaceToolExecutor` motorunu merkezi `ToolRegistry`'ye bağlar."""
    registry = ToolRegistry(audit_logger=audit_logger)

    def _list_handler(args: dict[str, Any], _ctx: ToolCallContext) -> Any:
        return json.loads(executor.execute_tool_call("list_files", args))

    def _read_handler(args: dict[str, Any], _ctx: ToolCallContext) -> Any:
        return json.loads(executor.execute_tool_call("read_file", args))

    def _write_handler(args: dict[str, Any], _ctx: ToolCallContext) -> Any:
        return json.loads(executor.execute_tool_call("write_file", args))

    registry.register_tool(
        RegisteredToolSpec(
            tool_id="list_files",
            name="List Workspace Files",
            description="Çalışma alanı içindeki dosya ve alt klasörleri listeler.",
            version="1.0.0",
            permission_level=PermissionLevel.READ_ONLY,
            required_args=(),
            allowed_args=("subdir",),
            workspace_scoped=True,
            side_effects="none",
            provider_compatibility=provider_compatibility,
            handler=_list_handler,
        )
    )
    registry.register_tool(
        RegisteredToolSpec(
            tool_id="read_file",
            name="Read Workspace File",
            description="Çalışma alanı içindeki metin dosyasını okur.",
            version="1.0.0",
            permission_level=PermissionLevel.READ_ONLY,
            required_args=("path",),
            allowed_args=("path",),
            workspace_scoped=True,
            side_effects="none",
            provider_compatibility=provider_compatibility,
            handler=_read_handler,
        )
    )
    registry.register_tool(
        RegisteredToolSpec(
            tool_id="write_file",
            name="Write Workspace File",
            description="Çalışma alanı içindeki dosyaya içerik yazar.",
            version="1.0.0",
            permission_level=PermissionLevel.WORKSPACE_WRITE,
            required_args=("path", "content"),
            allowed_args=("path", "content"),
            workspace_scoped=True,
            side_effects="workspace_file_write",
            provider_compatibility=provider_compatibility,
            handler=_write_handler,
        )
    )
    registry.register_tool(
        RegisteredToolSpec(
            tool_id="agy_cli_execute",
            name="Antigravity CLI Workspace Execution",
            description="Antigravity G082 CLI alt sürecini merkezi yetki denetimiyle çalıştırır.",
            version="1.0.0",
            permission_level=PermissionLevel.WORKSPACE_WRITE,
            required_args=(),
            allowed_args=("workspace_path",),
            workspace_scoped=True,
            side_effects="workspace_cli_execution",
            provider_compatibility=("antigravity_g082",),
            handler=None,
        )
    )
    registry.register_tool(
        RegisteredToolSpec(
            tool_id="agy_cli_plan",
            name="Antigravity CLI Read-Only Plan Mode",
            description="Antigravity G082 CLI alt sürecini salt-okunur plan modunda merkezi yetki denetimiyle çalıştırır.",
            version="1.0.0",
            permission_level=PermissionLevel.READ_ONLY,
            required_args=(),
            allowed_args=("workspace_path",),
            workspace_scoped=True,
            side_effects="none",
            provider_compatibility=("antigravity_g082",),
            handler=None,
        )
    )
    return registry


class WorkspaceToolGateway:
    """Sağlayıcıdan bağımsız, zorunlu merkezi araç yürütme geçidi (fail-closed).

    Bütün sağlayıcı araç çağrıları bu geçit üzerinden `ToolRegistry` ve
    `ToolPermissionEnforcer`'a yönlendirilir. Sağlayıcılar `ToolCallContext`
    içeriğini değiştiremez ve doğrudan yürütücüye erişemez.
    """

    def __init__(
        self,
        *,
        enforcer: ToolPermissionEnforcer,
        context: ToolCallContext,
        executor: ControlledWorkspaceToolExecutor | None = None,
        skill_registry: Any = None,
        approval_authority: Any = None,
        approval_verifier: Callable[[ToolCallContext, RegisteredToolSpec], bool] | None = None,
    ) -> None:
        if enforcer is None:
            raise ToolPermissionError("ToolGateway için ToolPermissionEnforcer zorunludur (fail-closed).")
        if context is None or not isinstance(context, ToolCallContext):
            raise ToolPermissionError("ToolGateway için güvenilir ToolCallContext zorunludur (fail-closed).")
        self._enforcer = enforcer
        self._context = context
        self._executor = executor
        self._skill_registry = skill_registry
        self._approval_authority = approval_authority
        self._approval_verifier = approval_verifier

    @property
    def provider_id(self) -> str:
        return self._context.provider_id

    @property
    def context(self) -> ToolCallContext:
        return self._context

    @property
    def enforcer(self) -> ToolPermissionEnforcer:
        return self._enforcer

    @property
    def executor(self) -> ControlledWorkspaceToolExecutor | None:
        return self._executor

    @property
    def effective_protected_paths(self) -> tuple[str, ...]:
        """Hem Enforcer hem Executor için etkin normalize edilmiş korumalı yol listesi."""
        merged = merge_protected_paths(self._context.protected_paths, include_defaults=True)
        return tuple(normalize_path(p) for p in merged)

    @property
    def touched_files(self) -> list[str]:
        if self._executor is None:
            return []
        return list(self._executor.touched_files)

    def execute_tool_call(self, tool_name: str, raw_arguments: str | dict[str, Any]) -> str:
        """Model/sağlayıcıdan gelen tek bir araç çağrısını merkezi yetki zincirinden geçirir."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            return json.dumps({"ok": False, "decision": "DENIED", "error": "Geçersiz araç adı."}, ensure_ascii=False)

        if isinstance(raw_arguments, str):
            try:
                parsed = json.loads(raw_arguments) if raw_arguments.strip() else {}
            except json.JSONDecodeError as exc:
                return json.dumps(
                    {"ok": False, "decision": "DENIED", "error": f"Geçersiz JSON argümanı: {redact_text(str(exc))}"},
                    ensure_ascii=False,
                )
        elif isinstance(raw_arguments, dict):
            parsed = dict(raw_arguments)
        else:
            return json.dumps({"ok": False, "decision": "DENIED", "error": "Argümanlar sözlük olmalıdır."}, ensure_ascii=False)

        if not isinstance(parsed, dict):
            return json.dumps({"ok": False, "decision": "DENIED", "error": "Argüman nesnesi JSON object olmalıdır."}, ensure_ascii=False)

        try:
            result = self._enforcer.invoke(
                tool_name.strip(),
                parsed,
                self._context,
                skill_registry=self._skill_registry,
                approval_authority=self._approval_authority,
                approval_verifier=self._approval_verifier,
            )
        except Exception as exc:  # noqa: BLE001 — fail-closed
            return json.dumps(
                {"ok": False, "decision": "SAFE_HALT", "error": f"Fail-closed: {redact_text(str(exc))}"},
                ensure_ascii=False,
            )

        if not result.get("ok"):
            auth: ToolAuthorizationResult | None = result.get("auth")
            decision = auth.decision if isinstance(auth, ToolAuthorizationResult) else "DENIED"
            violations = list(auth.violations) if isinstance(auth, ToolAuthorizationResult) else []
            missing = list(auth.missing_requirements) if isinstance(auth, ToolAuthorizationResult) else []
            err = result.get("error") or (auth.rationale if isinstance(auth, ToolAuthorizationResult) else "Yetki reddedildi.")
            return json.dumps(
                {
                    "ok": False,
                    "decision": decision,
                    "error": redact_text(str(err)),
                    "violations": violations,
                    "missing_requirements": missing,
                },
                ensure_ascii=False,
            )

        out = result.get("output")
        if isinstance(out, str):
            return out
        return json.dumps(out, default=str, ensure_ascii=False)

    def run_authorized_action(
        self,
        tool_id: str,
        args: dict[str, Any],
        action: Callable[[dict[str, Any], ToolCallContext], Any],
    ) -> dict[str, Any]:
        """Antigravity CLI gibi dış yürütücülü sağlayıcı aksiyonunu tek kullanımlık yetkiyle çalıştırır."""
        auth = self._enforcer.authorize(
            tool_id,
            args,
            self._context,
            skill_registry=self._skill_registry,
            approval_authority=self._approval_authority,
            approval_verifier=self._approval_verifier,
        )
        if not auth.allowed:
            return {"ok": False, "auth": auth, "output": None, "error": auth.rationale}
        return self._enforcer.execute_authorized(
            auth,
            args,
            self._context,
            skill_registry=self._skill_registry,
            approval_authority=self._approval_authority,
            approval_verifier=self._approval_verifier,
            action_override=action,
        )


def create_workspace_tool_gateway(
    *,
    workspace_dir: Path,
    context: ToolCallContext,
    audit_logger: AuditLogger | None = None,
    skill_registry: Any = None,
    approval_authority: Any = None,
    approval_verifier: Callable[[ToolCallContext, RegisteredToolSpec], bool] | None = None,
    registry: ToolRegistry | None = None,
    enforcer: ToolPermissionEnforcer | None = None,
    executor: ControlledWorkspaceToolExecutor | None = None,
    require_approval_ref: bool = False,
    require_protected_paths: bool = False,
) -> WorkspaceToolGateway:
    """Composition Root üzerinden çağrılan, fail-closed `WorkspaceToolGateway` oluşturucu.

    Varsayılan izin veya otomatik yetki verme fallback'i içermez; tüm izinler
    güvenilir `context` nesnesinden alınır. Kritik korumalı yollar `ToolCallContext`,
    `ToolPermissionEnforcer` ve `ControlledWorkspaceToolExecutor` arasında tutarlı
    biçimde birleştirilir.
    """
    if context is None or not isinstance(context, ToolCallContext):
        raise ToolPermissionError("create_workspace_tool_gateway için güvenilir ToolCallContext zorunludur.")
    if require_protected_paths and not context.protected_paths:
        raise ToolPermissionError("Güvenlik politikası gereği boş protected_paths ile ToolGateway başlatılamaz (fail-closed).")
    merged_protected = merge_protected_paths(context.protected_paths, include_defaults=True)
    effective_context = ToolCallContext(
        task_id=context.task_id,
        workspace_path=context.workspace_path,
        workspace_key=context.workspace_key,
        project_id=context.project_id,
        granted_permissions=context.granted_permissions,
        provider_id=context.provider_id,
        user_approved=context.user_approved,
        approval_ref=context.approval_ref,
        skill_id=context.skill_id,
        skill_version=context.skill_version,
        policy_version=context.policy_version,
        now_epoch=context.now_epoch,
        protected_paths=merged_protected,
        allowed_network_hosts=context.allowed_network_hosts,
    )
    ws_executor = executor or ControlledWorkspaceToolExecutor(
        workspace_dir,
        protected_paths=merged_protected,
        require_protected_paths=require_protected_paths,
    )
    tool_registry = registry or build_workspace_tool_registry(ws_executor, audit_logger=audit_logger)
    tool_enforcer = enforcer or ToolPermissionEnforcer(
        tool_registry,
        audit_logger=audit_logger,
        require_approval_ref=require_approval_ref,
        require_protected_paths=require_protected_paths,
        approval_verifier=approval_verifier,
    )
    return WorkspaceToolGateway(
        enforcer=tool_enforcer,
        context=effective_context,
        executor=ws_executor,
        skill_registry=skill_registry,
        approval_authority=approval_authority,
        approval_verifier=approval_verifier,
    )
