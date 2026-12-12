"""Antigravity G082 Pro (`agy` CLI) canlı sağlayıcı adaptörü.

Amaç:
    Resmî `agy` CLI ikilisini headless (`-p/--print --output-format json`)
    modda, sandbox ve güvenlik bayraklarını kapatmadan, mevcut Google Pro
    oturumu üzerinden çalıştırmak.

Çalışma Biçimi:
    - `GEMINI_API_KEY` veya `GOOGLE_GEMINI_BASE_URL` enjeksiyonu yapmaz;
      kullanıcının yerel `agy` oturumunu kullanır ve ham token/keyring dosyası
      okumaz.
    - `stderr`/`stdout` içindeki `AGY_ERROR: {...}` JSON satırını ve çıkış kodu
      3 durumlarını ayrıştırarak `ErrorCategory` + `retry_after_seconds` döner.
    - G082 hesap doğrulamasını desteklenen CLI durum kontrolü (`agy --version`,
      `agy models`) ve yapılandırılmış hesap etiketi / kullanıcı onayıyla
      gerçekleştirir.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from duru.core.budget import AttemptBudget, AttemptKind
from duru.core.errors import ErrorCategory, classify_error
from duru.data.handoff import snapshot_workspace_files
from duru.core.models import HandoffPacket, PermissionLevel, TaskEnvelope
from duru.core.protocols import ProcessRunner, ToolGatewayProtocol, get_factory  # injected via Composition Root
from duru.core.protocols import QuotaTracker, RateLimiter, get_factory  # injected via Composition Root
from duru.governance.redaction import redact_text

from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult
# prompt prepared by intelligence/execution layer (Provider independence)

_AGY_ERROR_PREFIX = "AGY_ERROR:"
_RESET_DURATION_RE = re.compile(
    r"Resets?\s+in\s+(?:(?P<hours>\d+)h)?(?:(?P<minutes>\d+)m)?(?:(?P<seconds>\d+)s)?",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ParsedAgyError:
    """`AGY_ERROR` yapılandırılmış hata satırından çıkarılan alanlar."""

    category: ErrorCategory
    message: str
    status: str | None = None
    error_code: int | None = None
    code_kind: str | None = None
    retryable: bool = False
    error_id: str | None = None
    retry_after_seconds: float | None = None


def parse_reset_duration_seconds(text: str) -> float | None:
    """`"Resets in 119h10m40s"` benzeri kota sıfırlanma süresini saniyeye çevirir."""
    match = _RESET_DURATION_RE.search(text or "")
    if not match:
        return None
    hours = int(match.group("hours") or 0)
    minutes = int(match.group("minutes") or 0)
    seconds = int(match.group("seconds") or 0)
    total = hours * 3600 + minutes * 60 + seconds
    return float(total) if total > 0 else None


def parse_agy_error(stderr: str, stdout: str = "", exit_code: int | None = None) -> ParsedAgyError | None:
    """`AGY_ERROR: {...}` çıktısını veya headless JSON hata zarfını ayrıştırır."""
    combined = "\n".join(part for part in (stderr, stdout) if part)
    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if _AGY_ERROR_PREFIX in line:
            _, _, payload_str = line.partition(_AGY_ERROR_PREFIX)
            payload_str = payload_str.strip()
            try:
                data = json.loads(payload_str)
            except json.JSONDecodeError:
                return ParsedAgyError(
                    category=classify_error(message=line, exit_code=exit_code),
                    message=redact_text(line),
                )
            short_error = redact_text(str(data.get("short_error") or payload_str))
            status = str(data.get("status") or "").upper() or None
            raw_code = data.get("error_code")
            error_code = int(raw_code) if isinstance(raw_code, int) else None
            code_kind = str(data.get("code_kind") or "") or None
            retryable = bool(data.get("retryable", False))
            error_id = str(data.get("error_id") or "") or None
            retry_after = parse_reset_duration_seconds(short_error)

            category = _map_agy_status_to_category(status, error_code, short_error)
            return ParsedAgyError(
                category=category,
                message=short_error,
                status=status,
                error_code=error_code,
                code_kind=code_kind,
                retryable=retryable,
                error_id=error_id,
                retry_after_seconds=retry_after,
            )

    # AGY_ERROR satırı yoksa ama --output-format json zarfında ERROR/CANCELED varsa yakala
    parsed_json = _try_parse_json_envelope(stdout)
    if isinstance(parsed_json, dict):
        env_status = str(parsed_json.get("status") or "").upper()
        if env_status in {"ERROR", "FAILED", "CANCELED"}:
            msg = redact_text(str(parsed_json.get("error") or parsed_json.get("message") or stderr or env_status))
            return ParsedAgyError(
                category=classify_error(message=msg, exit_code=exit_code),
                message=msg,
                status=env_status,
            )

    if exit_code not in (None, 0):
        msg = redact_text((stderr or stdout or f"agy çıkış kodu {exit_code}").strip())
        return ParsedAgyError(
            category=classify_error(message=msg, exit_code=exit_code),
            message=msg,
        )
    return None


def is_ambiguous_agy_auth_timeout(
    message: str,
    *,
    status: str | None = None,
    error_code: int | None = None,
) -> bool:
    """`authentication failed or timed out` gibi belirsiz CLI çıktılarını tespit eder."""
    if status in {"UNAUTHENTICATED", "PERMISSION_DENIED"} or error_code in (401, 403):
        return False
    lower = (message or "").lower()
    return ("authentication failed" in lower or "auth" in lower) and (
        "or timed out" in lower or "timed out" in lower
    )


def is_restricted_sandbox_user() -> bool:
    """Sürecin Windows `CodexSandbox*` kısıtlı kullanıcısı altında çalışıp çalışmadığını belirler."""
    user = (os.environ.get("USERNAME") or "").strip().lower()
    return user.startswith("codexsandbox")


def _map_agy_status_to_category(
    status: str | None, error_code: int | None, message: str
) -> ErrorCategory:
    if status in {"RESOURCE_EXHAUSTED"} or error_code == 429:
        return ErrorCategory.QUOTA_ERROR
    if status in {"UNAUTHENTICATED", "PERMISSION_DENIED"} or error_code in (401, 403):
        return ErrorCategory.AUTH_ERROR
    if status in {"DEADLINE_EXCEEDED"} or error_code in (408, 504):
        return ErrorCategory.TIMEOUT_ERROR
    if status in {"UNAVAILABLE"} or error_code in (502, 503):
        return ErrorCategory.CONNECTION_ERROR
    return classify_error(status_code=error_code, message=message)


def _try_parse_json_envelope(stdout: str) -> dict[str, Any] | None:
    text = (stdout or "").strip()
    if not text:
        return None
    for candidate in (text, *reversed(text.splitlines())):
        candidate = candidate.strip()
        if not candidate.startswith("{"):
            continue
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    return None


def resolve_agy_binary(explicit_path: str | None = None) -> str | None:
    """`agy` CLI ikilisini PATH veya bilinen Windows kurulum konumlarından bulur."""
    if explicit_path and Path(explicit_path).is_file():
        return explicit_path
    which_path = shutil.which("agy")
    if which_path:
        return which_path
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidate = Path(local_app) / "agy" / "bin" / "agy.exe"
        if candidate.is_file():
            return str(candidate)
    return None


class AntigravityG082Adapter(ProviderAdapter):
    """Öncelik 1: Resmî `agy` CLI (G082 Google Pro oturumu) adaptörü."""

    provider_id = "antigravity_g082"
    display_name = "Antigravity G082 Pro"

    def __init__(
        self,
        *,
        binary_path: str | None = None,
        model: str | None = None,
        mode: str = "auto",
        timeout_seconds: int = 300,
        expected_account_label: str = "G082 Pro",
        account_confirmed_by_user: bool = True,
        runner: ManagedSubprocessRunner | None = None,
        readonly_mode_policy: str = "plan",
        os_isolation_verified: bool = False,
        readonly_boundary_verified: bool = False,
    ) -> None:
        self._explicit_binary = binary_path
        self._model = model
        self._mode = mode
        self._timeout_seconds = max(5, int(timeout_seconds))
        self._expected_account_label = expected_account_label
        self._account_confirmed_by_user = account_confirmed_by_user
        self._runner = runner or get_factory("process_runner")()
        if readonly_mode_policy not in ("plan", "reject"):
            raise ValueError(f"Geçersiz readonly_mode_policy: {readonly_mode_policy!r}")
        self._readonly_mode_policy = readonly_mode_policy
        # Güvenlik politikası: OS-düzeyi izolasyon (Job Object / Restricted Token / NTFS ACL)
        # doğrulanmadıkça varsayılan olarak agy_cli_execute ve doğrulanmamış plan modu kapalıdır.
        self._os_isolation_verified = bool(os_isolation_verified)
        self._readonly_boundary_verified = bool(readonly_boundary_verified)

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            can_edit_files=True,
            can_run_commands=True,
            supports_streaming=True,
            cost_tier="subscription",
            rpm_limit=None,
        )

    def verify_account_session(self) -> dict[str, Any]:
        """Ham token/keyring dosyası okumadan `agy` sürüm ve aktif oturum durumunu doğrular."""
        binary = resolve_agy_binary(self._explicit_binary)
        if not binary:
            return {
                "ok": False,
                "reason": "agy CLI ikilisi bulunamadı.",
                "expected_account": self._expected_account_label,
            }
        ver_res = self._runner.run([binary, "--version"], cwd=Path.cwd(), timeout_seconds=15.0)
        models_res = self._runner.run([binary, "models"], cwd=Path.cwd(), timeout_seconds=25.0)
        models_ok = models_res.exit_code == 0 and bool(models_res.stdout.strip())
        return {
            "ok": ver_res.exit_code == 0 and models_ok and self._account_confirmed_by_user,
            "binary": binary,
            "version": ver_res.stdout.strip(),
            "models_accessible": models_ok,
            "expected_account": self._expected_account_label,
            "account_confirmed_by_user": self._account_confirmed_by_user,
            "verification_mode": "cli_session_plus_user_confirmation",
        }

    def health_check(self) -> bool:
        binary = resolve_agy_binary(self._explicit_binary)
        if not binary or not self._account_confirmed_by_user:
            return False
        res = self._runner.run([binary, "--version"], cwd=Path.cwd(), timeout_seconds=15.0)
        return res.exit_code == 0

    def read_usage_snapshots(
        self,
        *,
        observed_at: float | None = None,
        ttl_seconds: int = 300,
    ) -> list[QuotaSnapshot]:
        """`agy usage --json` komutunu salt okunur çalıştırıp kota kanıtlarını ayrıştırır."""
        binary = resolve_agy_binary(self._explicit_binary)
        if not binary or not self._account_confirmed_by_user:
            return []
        res = self._runner.run([binary, "usage", "--json"], cwd=Path.cwd(), timeout_seconds=20.0)
        if res.exit_code != 0:
            return []
        return parse_agy_usage_json(
            res.stdout,
            provider_id=self.provider_id,
            account_profile_id=sanitize_account_profile_id(self._expected_account_label),
            observed_at=observed_at if observed_at is not None else time.time(),
            ttl_seconds=ttl_seconds,
        )

    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
        *,
        budget: AttemptBudget | None = None,
        tool_gateway: ToolGatewayProtocol | None = None,
    ) -> ProviderExecutionResult:
        """Görevi `agy` CLI alt süreciyle yürütür (merkezi ToolGateway zorunludur).

        Garanti Kapsamı Notu:
            Ortak deneme bütçesi (`AttemptBudget`), Duru.ai'nin başlattığı her `agy`
            alt süreç çağrısını 1 deneme olarak garanti altına alır. `agy` CLI ve uzak
            Antigravity arka ucu içindeki görünmeyen uzak model çağrıları ve dahili
            yeniden denemeler bu garanti kapsamı dışındadır.
        """
        if tool_gateway is None:
            return ProviderExecutionResult(
                succeeded=False,
                error_category=ErrorCategory.POLICY_BLOCK,
                error_message="Merkezi ToolGateway olmadan Antigravity CLI yürütülemez (fail-closed).",
            )
        if tool_gateway.provider_id != self.provider_id:
            return ProviderExecutionResult(
                succeeded=False,
                error_category=ErrorCategory.POLICY_BLOCK,
                error_message=(
                    f"ToolGateway provider_id uyuşmazlığı: beklenen={self.provider_id!r}, "
                    f"alınan={tool_gateway.provider_id!r}."
                ),
            )

        binary = resolve_agy_binary(self._explicit_binary)
        if not binary:
            return ProviderExecutionResult(
                succeeded=False,
                error_category=ErrorCategory.CONNECTION_ERROR,
                error_message="Antigravity CLI (agy) ikilisi bulunamadı.",
            )
        if not self._account_confirmed_by_user:
            return ProviderExecutionResult(
                succeeded=False,
                error_category=ErrorCategory.AUTH_ERROR,
                error_message="G082 Pro oturum onayı doğrulanmadı.",
            )

        granted_perms = getattr(getattr(tool_gateway, "context", None), "granted_permissions", frozenset())
        has_write = PermissionLevel.WORKSPACE_WRITE in granted_perms
        has_read = PermissionLevel.READ_ONLY in granted_perms

        def _audit_block(reason: str) -> None:
            enf = getattr(tool_gateway, "enforcer", None)
            log_fn = getattr(enf, "_log", None)
            if callable(log_fn):
                log_fn(
                    "antigravity_cli_execution_blocked",
                    {
                        "task_id": envelope.task_id,
                        "provider_id": self.provider_id,
                        "reason": reason,
                    },
                )

        if has_write:
            if not self._os_isolation_verified:
                _audit_block("os_isolation_not_verified")
                return ProviderExecutionResult(
                    succeeded=False,
                    error_category=ErrorCategory.POLICY_BLOCK,
                    error_message=(
                        "Antigravity CLI (agy_cli_execute) OS-düzeyi izolasyon doğrulanmadan "
                        "çalıştırılamaz (fail-closed). Görev merkezi ToolGateway uyumlu "
                        "NVIDIA NIM / Ollama sağlayıcılarına yönlendirilmelidir."
                    ),
                )
            auth_tool_id = "agy_cli_execute"
            effective_mode = self._mode
        elif has_read:
            if self._readonly_mode_policy == "reject" or not self._readonly_boundary_verified:
                _audit_block("readonly_boundary_not_verified")
                return ProviderExecutionResult(
                    succeeded=False,
                    error_category=ErrorCategory.POLICY_BLOCK,
                    error_message=(
                        "Antigravity CLI (agy_cli_plan) doğrulanmış salt-okunur izolasyon "
                        "sınırı olmadan çalıştırılamaz (fail-closed)."
                    ),
                )
            auth_tool_id = "agy_cli_plan"
            effective_mode = "plan"
        else:
            auth_tool_id = "agy_cli_execute"
            effective_mode = "plan"

        workspace_dir.mkdir(parents=True, exist_ok=True)
        _, before_checksums = snapshot_workspace_files(workspace_dir)
        prompt = get_factory("prompt_builder")(envelope, handoff)

        # Not: `--sandbox` yalnızca CLI terminal kısıtlamalarını açar; Windows OS
        # izolasyonu yerine geçmez ve CLI iç araç döngüsü merkezi WorkspaceToolGateway
        # tarafından denetlenmez. `--disable-slash-commands` harici slash/skill
        # genişletmesini kapatır.
        cmd = [
            binary,
            "-p",
            prompt,
            "--mode",
            effective_mode,
            "--sandbox",
            "--disable-slash-commands",
            "--output-format",
            "json",
            "--print-timeout",
            f"{self._timeout_seconds}s",
        ]
        if self._model:
            cmd.extend(["--model", self._model])

        # Mevcut Google Pro aboneliğini kullan; proxy/API override değişkenlerini temizle.
        clean_env = dict(os.environ)
        for key in ("GEMINI_API_KEY", "GOOGLE_GEMINI_BASE_URL", "GOOGLE_API_KEY"):
            clean_env.pop(key, None)

        proc_holder: dict[str, Any] = {}

        def _authorized_cli_run(_args: dict[str, Any], _ctx: Any) -> dict[str, Any]:
            if budget is not None:
                budget.reserve(
                    AttemptKind.CLI_SUBPROCESS,
                    provider_id=self.provider_id,
                    detail="agy_cli_subprocess",
                )
            res_inner = self._runner.run(
                cmd,
                cwd=workspace_dir,
                env=clean_env,
                timeout_seconds=float(self._timeout_seconds + 15),
            )
            proc_holder["result"] = res_inner
            return {"exit_code": res_inner.exit_code, "timed_out": res_inner.timed_out}

        gw_res = tool_gateway.run_authorized_action(
            auth_tool_id,
            {"workspace_path": str(workspace_dir)},
            _authorized_cli_run,
        )
        if not gw_res.get("ok") or "result" not in proc_holder:
            changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
            auth_obj = gw_res.get("auth")
            violations = getattr(auth_obj, "violations", ())
            err_detail = gw_res.get("error") or (",".join(violations) if violations else "yetki reddedildi")
            return ProviderExecutionResult(
                succeeded=False,
                touched_files=changed,
                error_category=ErrorCategory.POLICY_BLOCK,
                error_message=redact_text(f"Antigravity CLI yetki kapısından geçemedi: {err_detail}"),
            )
        proc_res: ProcessResult = proc_holder["result"]
        changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)

        if proc_res.timed_out:
            return ProviderExecutionResult(
                succeeded=False,
                touched_files=changed,
                error_category=ErrorCategory.TIMEOUT_ERROR,
                error_message=f"Antigravity CLI zaman aşımına uğradı ({self._timeout_seconds}s).",
                raw_output=proc_res.stdout or proc_res.stderr,
            )

        parsed_err = parse_agy_error(proc_res.stderr, proc_res.stdout, proc_res.exit_code)
        if parsed_err is not None:
            resolved_cat = parsed_err.category
            resolved_msg = parsed_err.message
            # Belirsiz "authentication failed or timed out" mesajında gerçek oturum durumunu doğrula:
            if is_ambiguous_agy_auth_timeout(
                parsed_err.message,
                status=parsed_err.status,
                error_code=parsed_err.error_code,
            ):
                session_check = self.verify_account_session()
                if session_check.get("ok"):
                    resolved_cat = ErrorCategory.TIMEOUT_ERROR
                    resolved_msg = (
                        f"G082 oturumu geçerli doğrulandı; CLI el sıkışması/çağrısı zaman aşımına uğradı: "
                        f"{parsed_err.message}"
                    )
                elif is_restricted_sandbox_user():
                    resolved_cat = ErrorCategory.AUTH_ERROR
                    resolved_msg = (
                        "Kısıtlı Work/Sandbox kullanıcı bağlamı (CodexSandboxUsers) Windows DPAPI/Credential "
                        f"Manager oturumuna erişemiyor ({parsed_err.message}). Görevler doğrudan sandbox içinden "
                        "değil, normal kullanıcıda çalışan DuruRuntime kuyruğundan yürütülmelidir."
                    )
                else:
                    resolved_cat = ErrorCategory.AUTH_ERROR
                    resolved_msg = f"G082 oturum doğrulaması başarısız (yeniden oturum açma gerekli): {parsed_err.message}"

            return ProviderExecutionResult(
                succeeded=False,
                touched_files=changed,
                error_category=resolved_cat,
                error_message=resolved_msg,
                status_code=parsed_err.error_code,
                retry_after_seconds=parsed_err.retry_after_seconds,
                raw_output=proc_res.stdout or proc_res.stderr,
            )

        json_env = _try_parse_json_envelope(proc_res.stdout)
        summary = ""
        if json_env is not None:
            summary = redact_text(
                str(json_env.get("response") or json_env.get("result") or json_env.get("message") or "Antigravity CLI görevi tamamladı.")
            )
        else:
            summary = redact_text((proc_res.stdout or "Antigravity CLI görevi tamamladı.").strip()[:500])

        completed = list(envelope.planned_steps)
        if handoff and handoff.remaining_steps:
            completed = list(handoff.remaining_steps)

        return ProviderExecutionResult(
            succeeded=True,
            summary=summary,
            completed_steps=completed,
            remaining_steps=[],
            touched_files=changed,
            raw_output=proc_res.stdout,
        )
