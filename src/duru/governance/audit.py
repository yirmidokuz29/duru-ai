"""Sırları maskelenmiş yapılandırılmış denetim günlüğü (JSONL) modülü.

Amaç:
    Tüm görev yaşam döngüsü olaylarını (`task_started`, `provider_failed`,
    `handoff_created`, `auth_safe_halt`, `task_completed` vb.) `logs/audit.jsonl`
    dosyasına kalıcı ve izlenebilir biçimde kaydetmek.

Çalışma Biçimi:
    Her kayıt yazılmadan önce `core.redaction.redact_object` ile temizlenir;
    böylece log dosyalarına hiçbir gizli anahtar veya token yazılmaz.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from duru.core.models import utc_now_iso
from duru.governance.redaction import redact_object


class AuditLogger:
    """`logs/audit.jsonl` üzerine satır bazlı JSON denetim kayıtları yazar."""

    def __init__(self, log_path: Path) -> None:
        self._log_path = log_path
        self._log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def log_path(self) -> Path:
        return self._log_path

    def log(
        self,
        event: str,
        *,
        task_id: str | None = None,
        provider_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Olayı sırları maskeleyerek JSONL satırı olarak ekler."""
        record: dict[str, Any] = {
            "timestamp": utc_now_iso(),
            "event": event,
            "task_id": task_id,
            "provider_id": provider_id,
            "details": redact_object(details or {}),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._log_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def read_events(self) -> list[dict[str, Any]]:
        """Kaydedilmiş tüm denetim olaylarını okur."""
        if not self._log_path.is_file():
            return []
        events: list[dict[str, Any]] = []
        for raw_line in self._log_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line:
                events.append(json.loads(line))
        return events
