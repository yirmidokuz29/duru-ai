"""NVIDIA NIM (`https://integrate.api.nvidia.com/v1`) canlı sağlayıcı adaptörü.

Amaç:
    NVIDIA Build ücretsiz/prototipleme OpenAI-uyumlu uç noktası üzerinden
    kodlama ve araç çağırma yeteneğine sahip modelleri güvenli hız sınırı,
    HTTP 429/402/401 sınıflandırması ve kısıtlı çalışma alanı dosya yürütücüsü
    ile çalıştırmak.

Çalışma Biçimi:
    - API anahtarını yalnızca `NVIDIA_NIM_API_KEY` ortam değişkeninden (veya
      opsiyonel işletim sistemi kimlik kasasından) okur; asla loga/rapora yazmaz.
    - `SlidingWindowRateLimiter` (varsayılan güvenli 30 RPM, tavan 40 RPM)
      kullanır ve sunucu daha düşük bir limit bildirirse otomatik aşağı çeker.
    - HTTP `402` veya kredi/ücret gerektiren hatalarda `PAYMENT_REQUIRED`
      döndürerek güvenli duruşu tetikler.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from duru.core.budget import AttemptBudget, AttemptKind
from duru.core.config import NVIDIA_CODING_MODELS, ProviderConfigEntry
from duru.core.errors import ErrorCategory, WorkspaceBoundaryError, classify_error
from duru.data.handoff import snapshot_workspace_files
from duru.core.models import HandoffPacket, TaskEnvelope
from duru.core.protocols import QuotaTracker, RateLimiter, get_factory  # injected via Composition Root
from duru.governance.redaction import redact_text

from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult
from duru.core.protocols import ToolGatewayProtocol, get_factory  # injected via Composition Root
# prompt prepared by intelligence/execution layer (Provider independence)

NVIDIA_DEFAULT_BASE_URL = "https://integrate.api.nvidia.com/v1"
DEFAULT_CODING_MODELS = NVIDIA_CODING_MODELS


@dataclass(frozen=True, slots=True)
class HttpTransportResponse:
    """Test edilebilir HTTP yanıt zarfı."""

    status_code: int
    headers: dict[str, str]
    body_text: str


HttpTransportFn = Callable[
    [str, str, dict[str, str], dict[str, Any] | None, float],
    HttpTransportResponse,
]


def parse_retry_after(headers: Mapping[str, str]) -> float | None:
    """`Retry-After` başlığını (saniye veya HTTP tarihi) saniyeye çevirir."""
    lowered = {k.lower(): v for k, v in headers.items()}
    raw = lowered.get("retry-after")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        val = float(text)
        return val if val >= 0 else None
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        return max(0.0, dt.timestamp() - __import__("time").time())
    except (TypeError, ValueError):
        return None


def classify_nvidia_http_error(
    status_code: int,
    body_text: str,
    headers: Mapping[str, str] | None = None,
) -> tuple[ErrorCategory, float | None, str]:
    """NVIDIA NIM HTTP hata kodunu ve gövdesini `ErrorCategory` sınıfına ayırır."""
    clean_msg = redact_text((body_text or f"HTTP {status_code}").strip()[:600])
    retry_after = parse_retry_after(headers or {})
    lower = clean_msg.lower()

    if status_code == 402 or any(
        needle in lower
        for needle in ("payment required", "insufficient credits", "add credits", "paid tier")
    ):
        return ErrorCategory.PAYMENT_REQUIRED, retry_after, clean_msg

    if status_code in (401, 403):
        return ErrorCategory.AUTH_ERROR, retry_after, clean_msg

    if status_code == 429:
        return ErrorCategory.QUOTA_ERROR, retry_after, clean_msg

    if status_code == 400 and "degraded function cannot be invoked" in lower:
        return ErrorCategory.CONNECTION_ERROR, retry_after, clean_msg

    if status_code in (408, 504):
        return ErrorCategory.TIMEOUT_ERROR, retry_after, clean_msg

    if status_code in (500, 502, 503):
        return ErrorCategory.CONNECTION_ERROR, retry_after, clean_msg

    return classify_error(status_code=status_code, message=clean_msg), retry_after, clean_msg


def _urllib_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None,
    timeout_seconds: float,
) -> HttpTransportResponse:
    """Standart kütüphane `urllib.request` ile senkron HTTP çağrısı."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url=url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            raw_bytes = resp.read()
            resp_headers = {k: v for k, v in resp.headers.items()}
            return HttpTransportResponse(
                status_code=int(resp.status),
                headers=resp_headers,
                body_text=raw_bytes.decode("utf-8", errors="replace"),
            )
    except urllib.error.HTTPError as exc:
        err_bytes = exc.read()
        err_headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
        return HttpTransportResponse(
            status_code=int(exc.code),
            headers=err_headers,
            body_text=err_bytes.decode("utf-8", errors="replace"),
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        status = 408 if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower() else 503
        return HttpTransportResponse(
            status_code=status,
            headers={},
            body_text=str(exc),
        )


def resolve_nvidia_api_key(env_var: str = "NVIDIA_NIM_API_KEY") -> str | None:
    """API anahtarını yalnızca ortam değişkeninden (varsa) belleğe alır."""
    val = os.environ.get(env_var, "").strip()
    return val or None


class NvidiaNimAdapter(ProviderAdapter):
    """Öncelik 3: Resmî NVIDIA NIM OpenAI-uyumlu REST API adaptörü."""

    provider_id = "nvidia_nim"
    display_name = "NVIDIA API"

    def __init__(
        self,
        *,
        base_url: str = NVIDIA_DEFAULT_BASE_URL,
        model: str | None = None,
        fallback_models: tuple[str, ...] = DEFAULT_CODING_MODELS[1:],
        api_key_env: str = "NVIDIA_NIM_API_KEY",
        rpm_limit: int = 30,
        timeout_seconds: int = 120,
        backoff_seconds: float = 1.0,
        http_max_retries: int = 2,
        max_tool_rounds: int = 10,
        max_tokens: int = 4096,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        transport: HttpTransportFn | None = None,
        api_key_provider: Callable[[], str | None] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model or DEFAULT_CODING_MODELS[0]
        self._fallback_models = tuple(fallback_models)
        self._api_key_env = api_key_env
        self._timeout_seconds = max(1, int(timeout_seconds))
        self._backoff_seconds = max(0.0, float(backoff_seconds))
        self._http_max_retries = max(0, int(http_max_retries))
        self._max_tokens = max(1, int(max_tokens))
        self._max_tool_rounds = max(1, int(max_tool_rounds))
        self.rate_limiter = rate_limiter or get_factory("rate_limiter")(
            rpm_limit=rpm_limit, hard_ceiling_rpm=40
        )
        self._transport = transport or _urllib_transport
        self._api_key_provider = api_key_provider or (
            lambda: resolve_nvidia_api_key(self._api_key_env)
        )
        self._sleep_fn = sleep_fn or time.sleep

    @classmethod
    def from_config(cls, entry: ProviderConfigEntry | None) -> NvidiaNimAdapter:
        if entry is None:
            return cls()
        return cls(
            base_url=entry.base_url or NVIDIA_DEFAULT_BASE_URL,
            model=entry.model,
            fallback_models=entry.fallback_models,
            api_key_env=entry.api_key_env or "NVIDIA_NIM_API_KEY",
            rpm_limit=entry.rpm_limit or 30,
            timeout_seconds=entry.timeout_seconds,
            backoff_seconds=entry.backoff_seconds,
            http_max_retries=entry.http_max_retries,
            max_tool_rounds=entry.max_tool_rounds,
            max_tokens=entry.max_tokens,
        )

    def _request(
        self,
        method: str,
        endpoint: str,
        api_key: str,
        payload: dict[str, Any] | None = None,
        *,
        budget: AttemptBudget | None = None,
        initial_kind: AttemptKind = AttemptKind.MODEL_REQUEST,
    ) -> HttpTransportResponse:
        for retry in range(self._http_max_retries + 1):
            if budget is not None:
                kind = initial_kind if retry == 0 else AttemptKind.HTTP_RETRY
                budget.reserve(
                    kind,
                    provider_id=self.provider_id,
                    detail=f"{method} {endpoint} retry={retry}",
                )
            self.rate_limiter.acquire()
            response = self._transport(
                method, f"{self._base_url}/{endpoint}", self._auth_headers(api_key),
                payload, float(self._timeout_seconds),
            )
            self.rate_limiter.adapt_from_headers(response.headers)
            if retry == self._http_max_retries or response.status_code not in {408, 500, 502, 503, 504}:
                break
            delay = parse_retry_after(response.headers)
            self._sleep_fn(delay if delay is not None else self._backoff_seconds * (retry + 1))
        return response

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            can_edit_files=True,
            can_run_commands=False,
            supports_streaming=False,
            cost_tier="free_tier",
            rpm_limit=self.rate_limiter.rpm_limit,
        )

    def _auth_headers(self, api_key: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def list_available_models(self) -> tuple[bool, list[str], str]:
        """`GET /v1/models` ile erişilebilir modelleri listeler."""
        api_key = self._api_key_provider()
        if not api_key:
            return False, [], f"{self._api_key_env} tanımlı değil."
        resp = self._request("GET", "models", api_key)
        if resp.status_code != 200:
            _, _, msg = classify_nvidia_http_error(resp.status_code, resp.body_text, resp.headers)
            return False, [], msg
        try:
            data = json.loads(resp.body_text)
            ids = [str(item["id"]) for item in data.get("data", []) if isinstance(item, dict) and item.get("id")]
            return True, ids, ""
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            return False, [], f"Model listesi ayrıştırılamadı: {exc}"

    def health_check(self) -> bool:
        api_key = self._api_key_provider()
        if not api_key:
            return False
        if self._transport is _urllib_transport:
            ok, _, _ = self.list_available_models()
            return ok
        return True

    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
        *,
        budget: AttemptBudget | None = None,
        tool_gateway: ToolGatewayProtocol | None = None,
    ) -> ProviderExecutionResult:
        api_key = self._api_key_provider()
        if not api_key:
            return ProviderExecutionResult(
                succeeded=False,
                error_category=ErrorCategory.AUTH_ERROR,
                error_message=f"{self._api_key_env} ortam değişkeni tanımlı değil.",
                status_code=401,
            )

        if tool_gateway is not None and tool_gateway.provider_id != self.provider_id:
            return ProviderExecutionResult(
                succeeded=False,
                error_category=ErrorCategory.POLICY_BLOCK,
                error_message=(
                    f"ToolGateway provider_id uyuşmazlığı: beklenen={self.provider_id!r}, "
                    f"alınan={tool_gateway.provider_id!r}."
                ),
            )

        workspace_dir.mkdir(parents=True, exist_ok=True)
        _, before_checksums = snapshot_workspace_files(workspace_dir)
        prompt = get_factory("prompt_builder")(envelope, handoff)

        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "Sen Duru.ai icin calisan sinirli bir kodlama asistanisin. "
                    "Dosya islemleri icin yalnizca list_files, read_file ve write_file araclarini kullan. "
                    "Hedef dosyalari yazdiktan sonra gereksiz ek arac cagirma; kisa ozet yanit vererek bitir. "
                    "Calisma alani disina cikma ve gizli anahtar yazma."
                ),
            },
            {"role": "user", "content": prompt},
        ]

        last_text_output = ""
        fallback_models = iter(dict.fromkeys(m for m in self._fallback_models if m != self._model))
        active_model = self._model

        for round_idx in range(self._max_tool_rounds):
            payload = {
                "model": active_model,
                "messages": messages,
                "tools": get_factory("nvidia_tool_definitions"),
                "tool_choice": "auto",
                "temperature": 0.1,
                "max_tokens": self._max_tokens,
            }
            request_kind = (
                AttemptKind.MODEL_REQUEST
                if round_idx == 0
                else AttemptKind.TOOL_ROUND_MODEL_REQUEST
            )
            while True:
                resp = self._request(
                    "POST",
                    "chat/completions",
                    api_key,
                    payload,
                    budget=budget,
                    initial_kind=request_kind,
                )
                if resp.status_code not in {400, 404, 422}:
                    break
                error_text = resp.body_text.lower()
                is_degraded = resp.status_code == 400 and "degraded function cannot be invoked" in error_text
                is_missing_model = "model" in error_text and any(
                    marker in error_text
                    for marker in ("not found", "not_found", "unavailable", "not supported", "does not exist")
                )
                if not (is_degraded or is_missing_model):
                    break
                fallback = next(fallback_models, None)
                if fallback is None:
                    break
                active_model = fallback
                payload = {**payload, "model": active_model}
                request_kind = AttemptKind.MODEL_FALLBACK

            if resp.status_code != 200:
                cat, retry_after, err_msg = classify_nvidia_http_error(
                    resp.status_code, resp.body_text, resp.headers
                )
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                return ProviderExecutionResult(
                    succeeded=False,
                    touched_files=changed,
                    error_category=cat,
                    error_message=err_msg,
                    status_code=resp.status_code,
                    retry_after_seconds=retry_after,
                    raw_output=redact_text(resp.body_text),
                )

            try:
                body = json.loads(resp.body_text)
                choice = body["choices"][0]
                message = choice["message"]
            except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                return ProviderExecutionResult(
                    succeeded=False,
                    touched_files=changed,
                    error_category=ErrorCategory.RUNTIME_ERROR,
                    error_message=f"NVIDIA NIM yanıtı ayrıştırılamadı: {exc}",
                    raw_output=redact_text(resp.body_text),
                )

            content = message.get("content")
            if isinstance(content, str) and content.strip():
                last_text_output = redact_text(content.strip())

            tool_calls = message.get("tool_calls") or []
            if not tool_calls:
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                completed = list(envelope.planned_steps)
                if handoff and handoff.remaining_steps:
                    completed = list(handoff.remaining_steps)
                return ProviderExecutionResult(
                    succeeded=True,
                    summary=last_text_output or "NVIDIA NIM görevi tamamladı.",
                    completed_steps=completed,
                    remaining_steps=[],
                    touched_files=changed,
                    raw_output=last_text_output,
                )

            if tool_calls and tool_gateway is None:
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                return ProviderExecutionResult(
                    succeeded=False,
                    touched_files=changed,
                    error_category=ErrorCategory.POLICY_BLOCK,
                    error_message="Merkezi ToolGateway olmadan araç yürütülemez (fail-closed).",
                )

            messages.append(
                {
                    "role": "assistant",
                    "content": content or "",
                    "tool_calls": tool_calls,
                }
            )
            for tc in tool_calls:
                tc_id = str(tc.get("id") or "call_0")
                fn = tc.get("function") or {}
                fn_name = str(fn.get("name") or "")
                fn_args = fn.get("arguments") or "{}"
                try:
                    assert tool_gateway is not None
                    tool_result = tool_gateway.execute_tool_call(fn_name, fn_args)
                except WorkspaceBoundaryError as exc:
                    changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                    return ProviderExecutionResult(
                        succeeded=False,
                        touched_files=changed,
                        error_category=ErrorCategory.POLICY_BLOCK,
                        error_message=str(exc),
                    )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc_id,
                        "content": tool_result,
                    }
                )

        changed = set(get_factory("detect_changed_files")(before_checksums, workspace_dir))
        written = list(tool_gateway.touched_files) if tool_gateway is not None else []
        return ProviderExecutionResult(
            succeeded=False,
            touched_files=written if changed.intersection(written) else [],
            error_category=ErrorCategory.RUNTIME_ERROR,
            error_message=f"NVIDIA NIM maksimum araç turu ({self._max_tool_rounds}) aşıldı.",
            raw_output=last_text_output,
            tool_round_limit_reached=True,
        )
