"""Ollama yerel sağlayıcı adaptörü (`http://127.0.0.1:11434`).

Amaç:
    Antigravity G082 ve NVIDIA NIM sağlayıcılarının başarısız olması veya kota
    doldurması durumunda, görev zincirinin son halkası olarak yerel Ollama
    servisi üzerinden `qwen3:4b-instruct-2507-q4_K_M` modelini çalıştırmak.

Çalışma Biçimi:
    - Yalnızca loopback (`127.0.0.1`, `localhost`, `::1`) bağlantısına izin
      verir; harici ağ adreslerini reddeder.
    - Sağlık kontrolü ve model varlığı doğrulaması için `GET /api/tags`,
      sohbet/araç yürütme için `POST /api/chat` (`stream: false`) uç noktalarını
      kullanır.
    - Dosya işlemleri için `ControlledWorkspaceToolExecutor` (yalnızca
      `list_files`, `read_file`, `write_file`) kullanır; terminal/shell erişimi
      ve çalışma alanı dışına çıkış kesinlikle kapalıdır.
    - Tüm hata mesajları ve ham çıktılar `redact_text` ile maskelenir.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from duru.core.budget import AttemptBudget, AttemptKind
from duru.core.config import ProviderConfigEntry
from duru.core.errors import (
    ConfigValidationError,
    ErrorCategory,
    WorkspaceBoundaryError,
    classify_error,
)
from duru.data.handoff import snapshot_workspace_files
from duru.core.models import HandoffPacket, TaskEnvelope
from duru.governance.redaction import redact_text

from duru.providers.base import ProviderAdapter, ProviderCapabilities, ProviderExecutionResult
from duru.providers.nvidia_nim import HttpTransportFn, HttpTransportResponse
from duru.core.protocols import ToolGatewayProtocol, get_factory  # injected via Composition Root
# prompt prepared by intelligence/execution layer (Provider independence)

OLLAMA_DEFAULT_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_DEFAULT_MODEL = "qwen3:4b-instruct-2507-q4_K_M"
OLLAMA_DEFAULT_NUM_CTX = 4096
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_ollama_base_url(base_url: str) -> str:
    """Ollama temel URL'sinin yalnızca loopback adresine işaret ettiğini doğrular."""
    cleaned = (base_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ConfigValidationError(
            f"Ollama yalnızca http/https loopback adreslerini destekler: {base_url!r}"
        )
    host = (parsed.hostname or "").strip().lower()
    if host not in _LOOPBACK_HOSTS:
        raise ConfigValidationError(
            f"Güvenlik politikası gereği Ollama yalnızca localhost/127.0.0.1/::1 üzerinde çalışabilir; "
            f"geçersiz host: {host!r}"
        )
    return cleaned


def classify_ollama_http_error(
    status_code: int,
    body_text: str,
) -> tuple[ErrorCategory, str]:
    """Ollama HTTP hata kodunu ve gövdesini `ErrorCategory` sınıfına ayırır."""
    clean_msg = redact_text((body_text or f"HTTP {status_code}").strip()[:600])
    lower = clean_msg.lower()

    if status_code in (408, 504) or "timed out" in lower or "timeout" in lower:
        return ErrorCategory.TIMEOUT_ERROR, clean_msg

    if status_code == 404 or (
        "model" in lower
        and any(m in lower for m in ("not found", "does not exist", "try pulling"))
    ):
        return ErrorCategory.RUNTIME_ERROR, f"Ollama modeli bulunamadı: {clean_msg}"

    if status_code in (500, 502, 503) or any(
        m in lower
        for m in (
            "connection refused",
            "winerror 10061",
            "econnrefused",
            "actively refused",
            "failed to connect",
            "unreachable",
        )
    ):
        return ErrorCategory.CONNECTION_ERROR, clean_msg

    return classify_error(status_code=status_code, message=clean_msg), clean_msg


def _ollama_urllib_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None,
    timeout_seconds: float,
) -> HttpTransportResponse:
    """Standart kütüphane `urllib.request` ile yalnızca localhost HTTP çağrısı."""
    validate_ollama_base_url(url)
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
        err_str = str(exc)
        is_timeout = isinstance(exc, TimeoutError) or "timed out" in err_str.lower()
        return HttpTransportResponse(
            status_code=408 if is_timeout else 503,
            headers={},
            body_text=err_str,
        )


class OllamaLocalAdapter(ProviderAdapter):
    """Öncelik 3: Yerel Ollama REST API adaptörü (`http://127.0.0.1:11434`)."""

    provider_id = "ollama_local"
    display_name = "Ollama Yerel Model"

    def __init__(
        self,
        *,
        base_url: str = OLLAMA_DEFAULT_BASE_URL,
        model: str | None = None,
        timeout_seconds: int = 120,
        backoff_seconds: float = 1.0,
        http_max_retries: int = 0,
        max_tool_rounds: int = 10,
        max_tokens: int = 2048,
        num_ctx: int = OLLAMA_DEFAULT_NUM_CTX,
        transport: HttpTransportFn | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._base_url = validate_ollama_base_url(base_url)
        self._model = (model or OLLAMA_DEFAULT_MODEL).strip()
        self._timeout_seconds = max(1, int(timeout_seconds))
        self._backoff_seconds = max(0.0, float(backoff_seconds))
        self._http_max_retries = max(0, int(http_max_retries))
        self._max_tool_rounds = max(1, int(max_tool_rounds))
        self._max_tokens = max(1, int(max_tokens))
        self._num_ctx = max(512, int(num_ctx))
        self._transport = transport or _ollama_urllib_transport
        self._sleep_fn = sleep_fn or time.sleep

    @classmethod
    def from_config(cls, entry: ProviderConfigEntry | None) -> OllamaLocalAdapter:
        if entry is None:
            return cls()
        return cls(
            base_url=entry.base_url or OLLAMA_DEFAULT_BASE_URL,
            model=entry.model or OLLAMA_DEFAULT_MODEL,
            timeout_seconds=entry.timeout_seconds,
            backoff_seconds=entry.backoff_seconds,
            http_max_retries=entry.http_max_retries,
            max_tool_rounds=entry.max_tool_rounds,
            max_tokens=entry.max_tokens,
        )

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def model(self) -> str:
        return self._model

    @property
    def num_ctx(self) -> int:
        return self._num_ctx

    def capabilities(self) -> ProviderCapabilities:
        return ProviderCapabilities(
            can_edit_files=True,
            can_run_commands=False,
            supports_streaming=False,
            cost_tier="free_tier",
            rpm_limit=None,
        )

    def _headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(
        self,
        method: str,
        endpoint: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout_override: float | None = None,
        budget: AttemptBudget | None = None,
        initial_kind: AttemptKind = AttemptKind.MODEL_REQUEST,
    ) -> HttpTransportResponse:
        url = f"{self._base_url}/{endpoint.lstrip('/')}"
        validate_ollama_base_url(url)
        timeout = float(timeout_override if timeout_override is not None else self._timeout_seconds)
        response: HttpTransportResponse | None = None
        for retry in range(self._http_max_retries + 1):
            if budget is not None:
                kind = initial_kind if retry == 0 else AttemptKind.HTTP_RETRY
                budget.reserve(
                    kind,
                    provider_id=self.provider_id,
                    detail=f"{method} {endpoint} retry={retry}",
                )
            response = self._transport(method, url, self._headers(), payload, timeout)
            if retry == self._http_max_retries or response.status_code not in {500, 502, 503}:
                break
            self._sleep_fn(self._backoff_seconds * (retry + 1))
        assert response is not None
        return response

    def list_available_models(self) -> tuple[bool, list[str], str]:
        """`GET /api/tags` ile yerel Ollama servisindeki kurulu modelleri listeler."""
        resp = self._request("GET", "api/tags", timeout_override=min(10.0, float(self._timeout_seconds)))
        if resp.status_code != 200:
            _, msg = classify_ollama_http_error(resp.status_code, resp.body_text)
            return False, [], msg
        try:
            data = json.loads(resp.body_text)
            raw_models = data.get("models")
            if not isinstance(raw_models, list):
                return False, [], "Ollama /api/tags yanıtında geçerli 'models' listesi yok."
            names: list[str] = []
            for item in raw_models:
                if isinstance(item, dict):
                    name = str(item.get("name") or item.get("model") or "").strip()
                    if name:
                        names.append(name)
            return True, names, ""
        except (json.JSONDecodeError, TypeError, AttributeError) as exc:
            return False, [], redact_text(f"Ollama /api/tags yanıtı ayrıştırılamadı: {exc}")

    def is_model_available(self) -> tuple[bool, str]:
        """Yapılandırılan modelin yerel Ollama'da kurulu olup olmadığını kontrol eder."""
        ok, models, err = self.list_available_models()
        if not ok:
            return False, err
        if self._model in models:
            return True, ""
        return False, f"Model yerel Ollama servisinde bulunamadı: {self._model}"

    def health_check(self) -> bool:
        """Ollama servisinin ayakta olduğunu ve hedef modelin mevcut olduğunu doğrular."""
        ok, _ = self.is_model_available()
        return ok

    def execute(
        self,
        envelope: TaskEnvelope,
        handoff: HandoffPacket | None,
        workspace_dir: Path,
        *,
        budget: AttemptBudget | None = None,
        tool_gateway: ToolGatewayProtocol | None = None,
    ) -> ProviderExecutionResult:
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
                    "Sen Duru.ai icin calisan sinirli bir yerel kodlama asistanisin. "
                    "Dosya islemleri icin yalnizca list_files, read_file ve write_file araclarini kullan. "
                    "Hedef dosyalari yazdiktan sonra gereksiz ek arac cagirma; kisa ve net Turkce ozet yanit vererek bitir. "
                    "Calisma alani disina cikma, terminal/shell komutu deneme ve gizli anahtar yazma."
                ),
            },
            {"role": "user", "content": prompt},
        ]

        last_text_output = ""

        for round_idx in range(self._max_tool_rounds):
            payload: dict[str, Any] = {
                "model": self._model,
                "messages": messages,
                "tools": get_factory("nvidia_tool_definitions"),
                "stream": False,
                "options": {
                    "temperature": 0.1,
                    "num_predict": self._max_tokens,
                    "num_ctx": self._num_ctx,
                },
            }
            request_kind = (
                AttemptKind.MODEL_REQUEST
                if round_idx == 0
                else AttemptKind.TOOL_ROUND_MODEL_REQUEST
            )
            resp = self._request(
                "POST",
                "api/chat",
                payload,
                budget=budget,
                initial_kind=request_kind,
            )

            if resp.status_code != 200:
                cat, err_msg = classify_ollama_http_error(resp.status_code, resp.body_text)
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                return ProviderExecutionResult(
                    succeeded=False,
                    touched_files=changed,
                    error_category=cat,
                    error_message=err_msg,
                    status_code=resp.status_code,
                    raw_output=redact_text(resp.body_text),
                )

            try:
                body = json.loads(resp.body_text)
                if not isinstance(body, dict) or not isinstance(body.get("message"), dict):
                    raise ValueError("Yanıt nesnesinde geçerli 'message' alanı yok.")
                message = body["message"]
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                return ProviderExecutionResult(
                    succeeded=False,
                    touched_files=changed,
                    error_category=ErrorCategory.RUNTIME_ERROR,
                    error_message=redact_text(f"Ollama yanıtı ayrıştırılamadı: {exc}"),
                    raw_output=redact_text(resp.body_text),
                )

            content = message.get("content")
            if isinstance(content, str) and content.strip():
                last_text_output = redact_text(content.strip())

            tool_calls = message.get("tool_calls") or []
            if not isinstance(tool_calls, list):
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                return ProviderExecutionResult(
                    succeeded=False,
                    touched_files=changed,
                    error_category=ErrorCategory.RUNTIME_ERROR,
                    error_message="Ollama yanıtındaki 'tool_calls' alanı geçerli bir liste değil.",
                    raw_output=redact_text(resp.body_text),
                )

            if not tool_calls:
                changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                completed = list(envelope.planned_steps)
                if handoff and handoff.remaining_steps:
                    completed = list(handoff.remaining_steps)
                return ProviderExecutionResult(
                    succeeded=True,
                    summary=last_text_output or "Ollama yerel model görevi tamamladı.",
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
                    "content": content if isinstance(content, str) else "",
                    "tool_calls": tool_calls,
                }
            )
            for tc in tool_calls:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") or {}
                if not isinstance(fn, dict):
                    continue
                fn_name = str(fn.get("name") or "")
                fn_args = fn.get("arguments")
                if fn_args is None:
                    fn_args = {}
                try:
                    assert tool_gateway is not None
                    tool_result = tool_gateway.execute_tool_call(fn_name, fn_args)
                except WorkspaceBoundaryError as exc:
                    changed = get_factory("detect_changed_files")(before_checksums, workspace_dir)
                    return ProviderExecutionResult(
                        succeeded=False,
                        touched_files=changed,
                        error_category=ErrorCategory.POLICY_BLOCK,
                        error_message=redact_text(str(exc)),
                    )
                messages.append(
                    {
                        "role": "tool",
                        "content": tool_result,
                    }
                )

        changed = set(get_factory("detect_changed_files")(before_checksums, workspace_dir))
        written = list(tool_gateway.touched_files) if tool_gateway is not None else []
        return ProviderExecutionResult(
            succeeded=False,
            touched_files=written if changed.intersection(written) else [],
            error_category=ErrorCategory.RUNTIME_ERROR,
            error_message=f"Ollama maksimum araç turu ({self._max_tool_rounds}) aşıldı.",
            raw_output=last_text_output,
            tool_round_limit_reached=True,
        )
