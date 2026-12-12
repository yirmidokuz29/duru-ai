"""Sağlayıcı hız sınırı (Sliding Window Rate Limiter) modülü.

Amaç:
    NVIDIA NIM (`integrate.api.nvidia.com/v1`) gibi ücretsiz katman API'lerinde
    40 RPM tavanına çarpmadan önce yerel istek hızını sınırlamak ve sunucu
    yanıt başlıkları daha düşük bir sınır bildirirse üst sınırı dinamik olarak
    aşağı çekmek.

Çalışma Biçimi:
    Kayan pencere (`window_seconds`, varsayılan 60 sn) içinde en fazla
    `rpm_limit` kadar isteğe izin verir. Testlerde beklemeden doğrulama
    yapabilmek için `clock` ve `sleep_fn` enjekte edilebilir.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable, Mapping


class SlidingWindowRateLimiter:
    """Thread-safe kayan pencere istek hız sınırlayıcı."""

    def __init__(
        self,
        *,
        rpm_limit: int = 30,
        hard_ceiling_rpm: int = 40,
        window_seconds: float = 60.0,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        if rpm_limit <= 0 or hard_ceiling_rpm <= 0:
            raise ValueError("rpm_limit ve hard_ceiling_rpm pozitif olmalıdır.")
        if window_seconds <= 0:
            raise ValueError("window_seconds pozitif olmalıdır.")
        self._hard_ceiling = hard_ceiling_rpm
        self._rpm_limit = min(rpm_limit, hard_ceiling_rpm)
        self._window = float(window_seconds)
        self._clock = clock or time.monotonic
        self._sleep = sleep_fn or time.sleep
        self._timestamps: deque[float] = deque()
        self._lock = threading.Lock()
        self.total_waited_seconds: float = 0.0
        self.acquire_count: int = 0

    @property
    def rpm_limit(self) -> int:
        """Anlık etkin dakika başı istek üst sınırını döndürür."""
        with self._lock:
            return self._rpm_limit

    def lower_limit(self, observed_limit: int) -> int:
        """Sunucu daha düşük bir sınır bildirirse etkin RPM limitini aşağı çeker."""
        if observed_limit <= 0:
            return self.rpm_limit
        with self._lock:
            self._rpm_limit = max(1, min(self._rpm_limit, self._hard_ceiling, observed_limit))
            return self._rpm_limit

    def adapt_from_headers(self, headers: Mapping[str, str]) -> int:
        """HTTP yanıt başlıklarından (`x-ratelimit-limit-requests` vb.) düşük sınırı öğrenir."""
        lowered = {k.lower(): v for k, v in headers.items()}
        for header_name in ("x-ratelimit-limit-requests", "ratelimit-limit", "x-ratelimit-limit"):
            raw = lowered.get(header_name)
            if raw is not None:
                try:
                    parsed = int(str(raw).strip())
                except ValueError:
                    continue
                return self.lower_limit(parsed)
        return self.rpm_limit

    def acquire(self) -> float:
        """Kota penceresinde yer açılana kadar bekler ve bu çağrıda beklenen süreyi döner."""
        waited_this_call = 0.0
        while True:
            wait_for = 0.0
            with self._lock:
                now = self._clock()
                cutoff = now - self._window
                while self._timestamps and self._timestamps[0] <= cutoff:
                    self._timestamps.popleft()

                if len(self._timestamps) < self._rpm_limit:
                    self._timestamps.append(now)
                    self.acquire_count += 1
                    self.total_waited_seconds += waited_this_call
                    return waited_this_call

                oldest = self._timestamps[0]
                wait_for = max(0.001, (oldest + self._window) - now)

            self._sleep(wait_for)
            waited_this_call += wait_for
