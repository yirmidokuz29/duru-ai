"""Görev başına ortak deneme bütçesi (`AttemptBudget`) modülü (Faz 5.3+).

Amaç:
    Adaptör, HTTP taşıyıcısı, model fallback, araç turu sonrası yeni model
    istekleri ve başarısız health_check kontrolleri boyunca tek bir atomik
    SQLite deneme bütçesini (`max_total_attempts_per_task`) uygulamak.

Kurallar:
    - Her gerçek gönderim öncesi `reserve()` çağrılır ve SQLite `tasks.attempt_count`
      `BEGIN IMMEDIATE` ile atomik olarak artırılır.
    - Adaptör dönüşünde veya görev tamamlanırken sayaç ikinci kez artırılmaz.
    - Başarılı yerel araç çalıştırmaları deneme tüketmez; araç sonucundan sonra
      modele gönderilen her yeni model isteği 1 deneme tüketir.
    - `health_check_attempt` ortak bütçeden düşer ancak gerçek model
      gönderimlerinden ayrı raporlanır.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from duru.core.protocols import AttemptBudgetStore

if TYPE_CHECKING:
    from duru.core.models import AgentSpec


class AttemptKind(StrEnum):
    """Ortak görev bütçesinden tüketilen deneme türleri."""

    HEALTH_CHECK_ATTEMPT = "health_check_attempt"
    MODEL_REQUEST = "model_request"
    HTTP_RETRY = "http_retry"
    MODEL_FALLBACK = "model_fallback"
    TOOL_ROUND_MODEL_REQUEST = "tool_round_model_request"
    CLI_SUBPROCESS = "cli_subprocess"


class AttemptBudget:
    """SQLite destekli, görev başına ortak atomik deneme bütçesi."""

    def __init__(
        self,
        *,
        task_store: AttemptBudgetStore,
        task_id: str,
        worker_id: str,
        max_attempts: int,
        initial_used: int = 0,
        clock: Callable[[], float],
    ) -> None:
        self._task_store = task_store
        self._task_id = task_id
        self._worker_id = worker_id
        self._max_attempts = max(1, int(max_attempts))
        self._used = max(0, int(initial_used))
        self._clock = clock
        self._health_check_attempts = 0
        self._model_attempts = 0
        self._records: list[dict[str, Any]] = []
        self._agent_usage: dict[str, int] = {}
        self._lock = threading.Lock()

    @property
    def max_attempts(self) -> int:
        return self._max_attempts

    @property
    def used(self) -> int:
        return self._used

    @property
    def remaining(self) -> int:
        return max(0, self._max_attempts - self._used)

    @property
    def health_check_attempts(self) -> int:
        return self._health_check_attempts

    @property
    def model_attempts(self) -> int:
        return self._model_attempts

    @property
    def records(self) -> list[dict[str, Any]]:
        return list(self._records)

    def agent_used(self, agent_id: str) -> int:
        """Belirli bir alt ajanın bu görev bütçesinden tükettiği deneme sayısını döndürür."""
        with self._lock:
            return self._agent_usage.get(agent_id, 0)

    def reserve_for_agent(
        self,
        agent_spec: AgentSpec,
        kind: AttemptKind,
        *,
        provider_id: str | None = None,
        detail: str = "",
    ) -> int:
        """Alt ajan payı (`max_attempts_share`) ve ortak görev bütçesi sınırıyla atomik rezervasyon yapar."""
        with self._lock:
            current_agent_used = self._agent_usage.get(agent_spec.agent_id, 0)
            if current_agent_used >= agent_spec.max_attempts_share:
                raise ValueError(
                    f"Ajan '{agent_spec.agent_id}' deneme payını aştı "
                    f"({current_agent_used}/{agent_spec.max_attempts_share})."
                )
            new_used = self.reserve(
                kind,
                provider_id=provider_id,
                detail=detail or f"agent:{agent_spec.agent_id}",
            )
            self._agent_usage[agent_spec.agent_id] = current_agent_used + 1
            return new_used

    def reserve(
        self,
        kind: AttemptKind,
        *,
        provider_id: str | None = None,
        detail: str = "",
    ) -> int:
        """Gönderim öncesi lease ve tavan kontrolüyle atomik olarak 1 deneme rezerve eder."""
        new_used = self._task_store.reserve_attempt(
            self._task_id,
            worker_id=self._worker_id,
            max_total_attempts=self._max_attempts,
            now_ts=self._clock(),
            kind=kind.value,
            provider_id=provider_id,
            detail=detail,
        )
        self._used = new_used
        if kind == AttemptKind.HEALTH_CHECK_ATTEMPT:
            self._health_check_attempts += 1
        else:
            self._model_attempts += 1
        self._records.append(
            {
                "attempt_number": new_used,
                "attempt_kind": kind.value,
                "provider_id": provider_id,
                "detail": detail,
            }
        )
        return new_used
