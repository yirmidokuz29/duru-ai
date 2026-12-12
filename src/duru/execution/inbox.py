"""Yerel görev kuyruğu girişi (`tasks/inbox/`) izleyicisi.

Amaç:
    `tasks/inbox/*.json` dosyalarını okuyup doğrulamak, benzersiz görev kimliği
    atamak, yinelenen `dedupe_key` isteklerini engellemek ve görevleri kalıcı
    kuyruğa aktarmak.

Çalışma Biçimi:
    Her geçerli JSON görev dosyasını `TaskEnvelope` olarak ayrıştırır,
    `TaskStore.enqueue` ile veritabanına yazar ve alınan inbox dosyasını temizler.
"""

from __future__ import annotations

import json
from pathlib import Path

from duru.governance.audit import AuditLogger
from duru.core.errors import DuplicateTaskExecutionError, ProtectedPathError
from duru.data.lock_manager import WorkspaceLockManager
from duru.core.models import DuruPaths, TaskEnvelope
from duru.data.task_store import TaskStore


class InboxWatcher:
    """`tasks/inbox` dizinindeki yeni görev dosyalarını kuyruğa alır."""

    def __init__(
        self,
        paths: DuruPaths,
        task_store: TaskStore,
        lock_manager: WorkspaceLockManager,
        audit: AuditLogger,
    ) -> None:
        self._paths = paths
        self._task_store = task_store
        self._lock_manager = lock_manager
        self._audit = audit

    def ingest_all(self) -> list[str]:
        """`tasks/inbox/*.json` dosyalarını sırayla alır ve kuyruğa eklenen ID'leri döner."""
        self._paths.ensure_dirs()
        accepted_ids: list[str] = []
        for file_path in sorted(self._paths.inbox_dir.glob("*.json")):
            if file_path.name.startswith(".tmp_"):
                continue
            try:
                raw = json.loads(file_path.read_text(encoding="utf-8"))
                envelope = TaskEnvelope.from_dict(raw)
                self._lock_manager.assert_not_protected(envelope.workspace_path)
                task_id = self._task_store.enqueue(envelope)
            except (DuplicateTaskExecutionError, ProtectedPathError, ValueError, json.JSONDecodeError) as exc:
                self._audit.log(
                    "inbox_rejected",
                    details={"file": file_path.name, "reason": str(exc)},
                )
                rejected_target = self._paths.failed_dir / f"rejected_{file_path.name}"
                file_path.replace(rejected_target)
                continue

            self._task_store.record_event(
                task_id,
                "task_ingested",
                payload={"source_file": file_path.name, "title": envelope.title},
            )
            self._audit.log(
                "task_ingested",
                task_id=task_id,
                details={"source_file": file_path.name, "title": envelope.title},
            )
            file_path.unlink()
            accepted_ids.append(task_id)
        return accepted_ids
