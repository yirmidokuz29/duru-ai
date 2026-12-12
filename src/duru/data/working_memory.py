"""Faz 3.2.1 — Working Memory Foundation (`duru.data.working_memory`).

Amaç:
    Devam eden görevlerin aktif çalışma bağlamını, checkpoint/handoff durumunu ve
    yaşam döngüsünü mevcut SQLite (`DatabaseHandle`) üzerinde `workspace_key`
    izolasyonu ve sır maskeleme (`redaction`) ile güvenli biçimde yönetmek.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import CheckpointRecord, HandoffPacket, utc_now_iso
from duru.data.task_store import DatabaseHandle
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class WorkingMemoryError(DuruError):
    """Working Memory katmanı genel hatası."""


class WorkingMemoryIsolationError(WorkingMemoryError):
    """Başka bir workspace'e ait Working Memory kaydına yetkisiz erişim hatası."""


class WorkingMemoryStatus(StrEnum):
    """Working Memory görev yaşam döngüsü durumları."""

    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CLEARED = "cleared"


def _validate_task_id(task_id: str) -> str:
    if not isinstance(task_id, str) or not _TASK_ID_RE.match(task_id.strip()):
        raise ValueError(f"Geçersiz task_id: {task_id!r}")
    return task_id.strip()


@dataclass(frozen=True)
class WorkingMemoryRecord:
    """Tek bir görevin Working Memory kaydı."""

    task_id: str
    workspace_key: str
    workspace_path: str
    status: WorkingMemoryStatus
    context: dict[str, Any]
    checkpoint: dict[str, Any] | None
    handoff_version: int
    current_provider: str | None
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "task_id": self.task_id,
                    "workspace_key": self.workspace_key,
                    "workspace_path": self.workspace_path,
                    "status": self.status.value,
                    "context": dict(self.context),
                    "checkpoint": dict(self.checkpoint) if self.checkpoint is not None else None,
                    "handoff_version": self.handoff_version,
                    "current_provider": self.current_provider,
                    "created_at": self.created_at,
                    "updated_at": self.updated_at,
                }
            )
        )


class WorkingMemoryStore:
    """SQLite destekli, `workspace_key` izole Working Memory deposu (`MemoryStoreProtocol` uyumlu)."""

    def __init__(self, db: DatabaseHandle) -> None:
        self._db = db

    @staticmethod
    def _row_to_record(row: Any) -> WorkingMemoryRecord:
        try:
            ctx = json.loads(row["context_json"])
            if not isinstance(ctx, dict):
                ctx = {}
        except Exception:
            ctx = {}
        cp: dict[str, Any] | None = None
        if row["checkpoint_json"]:
            try:
                parsed_cp = json.loads(row["checkpoint_json"])
                if isinstance(parsed_cp, dict):
                    cp = parsed_cp
            except Exception:
                cp = None
        return WorkingMemoryRecord(
            task_id=str(row["task_id"]),
            workspace_key=str(row["workspace_key"]),
            workspace_path=str(row["workspace_path"]),
            status=WorkingMemoryStatus(str(row["status"])),
            context=ctx,
            checkpoint=cp,
            handoff_version=int(row["handoff_version"]),
            current_provider=row["current_provider"],
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def _require_isolated_row(self, conn: Any, task_id: str, workspace_key: str) -> Any:
        row = conn.execute("SELECT * FROM working_memory WHERE task_id = ?", (task_id,)).fetchone()
        if row is None:
            return None
        if str(row["workspace_key"]) != workspace_key:
            raise WorkingMemoryIsolationError(
                f"Yetkisiz erişim: task_id={task_id!r} bu workspace'e ait değil."
            )
        return row

    def create_context(
        self,
        task_id: str,
        workspace_path: str | Path,
        *,
        context: dict[str, Any] | None = None,
        provider_id: str | None = None,
    ) -> WorkingMemoryRecord:
        tid = _validate_task_id(task_id)
        norm = normalize_path(workspace_path)
        ws_key = workspace_key_for(norm)
        cleaned = redact_object(dict(context or {}))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = self._require_isolated_row(conn, tid, ws_key)
            if existing is not None:
                conn.execute("ROLLBACK")
                raise WorkingMemoryError(f"Working Memory zaten mevcut: {tid}")
            conn.execute(
                """
                INSERT INTO working_memory (
                    task_id, workspace_key, workspace_path, status,
                    context_json, checkpoint_json, handoff_version,
                    current_provider, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, NULL, 0, ?, ?, ?)
                """,
                (
                    tid,
                    ws_key,
                    norm,
                    WorkingMemoryStatus.ACTIVE.value,
                    json.dumps(cleaned, ensure_ascii=False),
                    provider_id,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM working_memory WHERE task_id = ?", (tid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_record(row)

    def get_task_context(self, task_id: str, workspace_path: str | Path) -> WorkingMemoryRecord | None:
        tid = _validate_task_id(task_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            row = self._require_isolated_row(conn, tid, ws_key)
            return self._row_to_record(row) if row is not None else None

    def update_context(
        self,
        task_id: str,
        workspace_path: str | Path,
        updates: dict[str, Any],
        *,
        status: WorkingMemoryStatus | None = None,
        provider_id: str | None = None,
    ) -> WorkingMemoryRecord:
        tid = _validate_task_id(task_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        cleaned_updates = redact_object(dict(updates))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_row(conn, tid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                raise WorkingMemoryError(f"Working Memory bulunamadı: {tid}")
            merged = self._row_to_record(row).context
            merged.update(cleaned_updates)
            new_status = status.value if status is not None else str(row["status"])
            new_provider = provider_id if provider_id is not None else row["current_provider"]
            conn.execute(
                """
                UPDATE working_memory
                SET status = ?, context_json = ?, current_provider = ?, updated_at = ?
                WHERE task_id = ? AND workspace_key = ?
                """,
                (new_status, json.dumps(merged, ensure_ascii=False), new_provider, now, tid, ws_key),
            )
            updated_row = conn.execute("SELECT * FROM working_memory WHERE task_id = ?", (tid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_record(updated_row)

    def save_checkpoint(
        self,
        task_id: str,
        workspace_path: str | Path,
        checkpoint: CheckpointRecord | dict[str, Any],
    ) -> WorkingMemoryRecord:
        tid = _validate_task_id(task_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        payload = asdict(checkpoint) if isinstance(checkpoint, CheckpointRecord) else dict(checkpoint)
        cleaned = redact_object(payload)
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_row(conn, tid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                raise WorkingMemoryError(f"Working Memory bulunamadı: {tid}")
            conn.execute(
                """
                UPDATE working_memory
                SET checkpoint_json = ?, updated_at = ?
                WHERE task_id = ? AND workspace_key = ?
                """,
                (json.dumps(cleaned, ensure_ascii=False), now, tid, ws_key),
            )
            updated_row = conn.execute("SELECT * FROM working_memory WHERE task_id = ?", (tid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_record(updated_row)

    def restore_from_checkpoint(self, task_id: str, workspace_path: str | Path) -> dict[str, Any] | None:
        rec = self.get_task_context(task_id, workspace_path)
        if rec is None:
            return None
        return dict(rec.checkpoint) if rec.checkpoint is not None else None

    def apply_handoff(
        self,
        task_id: str,
        workspace_path: str | Path,
        handoff: HandoffPacket,
        *,
        next_provider: str,
    ) -> WorkingMemoryRecord:
        tid = _validate_task_id(task_id)
        if handoff.task_id != tid:
            raise WorkingMemoryError(f"Handoff task_id uyuşmazlığı: {handoff.task_id!r} != {tid!r}")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_row(conn, tid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                raise WorkingMemoryError(f"Working Memory bulunamadı: {tid}")
            merged = self._row_to_record(row).context
            merged.update(
                redact_object(
                    {
                        "previous_provider": handoff.previous_provider,
                        "completed_steps": list(handoff.completed_steps),
                        "remaining_steps": list(handoff.remaining_steps),
                        "touched_files": list(handoff.touched_files),
                    }
                )
            )
            conn.execute(
                """
                UPDATE working_memory
                SET context_json = ?, handoff_version = ?, current_provider = ?, updated_at = ?
                WHERE task_id = ? AND workspace_key = ?
                """,
                (
                    json.dumps(merged, ensure_ascii=False),
                    int(handoff.handoff_version),
                    next_provider,
                    now,
                    tid,
                    ws_key,
                ),
            )
            updated_row = conn.execute("SELECT * FROM working_memory WHERE task_id = ?", (tid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_record(updated_row)

    def pause_task(self, task_id: str, workspace_path: str | Path) -> WorkingMemoryRecord:
        return self.update_context(task_id, workspace_path, {}, status=WorkingMemoryStatus.PAUSED)

    def resume_task(self, task_id: str, workspace_path: str | Path) -> WorkingMemoryRecord:
        return self.update_context(task_id, workspace_path, {}, status=WorkingMemoryStatus.ACTIVE)

    def complete_task(
        self, task_id: str, workspace_path: str | Path, *, summary: str = ""
    ) -> WorkingMemoryRecord:
        updates = {"completion_summary": summary} if summary else {}
        return self.update_context(task_id, workspace_path, updates, status=WorkingMemoryStatus.COMPLETED)

    def fail_task(
        self, task_id: str, workspace_path: str | Path, *, reason: str = ""
    ) -> WorkingMemoryRecord:
        updates = {"failure_reason": reason} if reason else {}
        return self.update_context(task_id, workspace_path, updates, status=WorkingMemoryStatus.FAILED)

    def clear_context(self, task_id: str, workspace_path: str | Path) -> bool:
        tid = _validate_task_id(task_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_row(conn, tid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                return False
            conn.execute("DELETE FROM working_memory WHERE task_id = ? AND workspace_key = ?", (tid, ws_key))
            conn.execute("COMMIT")
            return True

    # ------------------------------------------------------------------
    # MemoryStoreProtocol implementation (Working layer only; AI-Memory V2 read-only)
    # ------------------------------------------------------------------

    def put(self, layer: str, key: str, payload: dict[str, Any], tags: tuple[str, ...] = ()) -> None:
        if layer != "working":
            raise WorkingMemoryError(
                f"WorkingMemoryStore yalnızca 'working' katmanını kabul eder; reddedilen: {layer!r}"
            )
        ws_path = payload.get("workspace_path")
        if not ws_path:
            raise ValueError("WorkingMemoryStore.put için payload['workspace_path'] zorunludur.")
        data = {k: v for k, v in payload.items() if k != "workspace_path"}
        if tags:
            data["tags"] = list(tags)
        existing = self.get_task_context(key, ws_path)
        if existing is None:
            self.create_context(key, ws_path, context=data)
        else:
            self.update_context(key, ws_path, data)

    def query(self, layer: str, text: str, limit: int = 10) -> list[dict[str, Any]]:
        if layer != "working":
            raise WorkingMemoryError(
                f"WorkingMemoryStore yalnızca 'working' katmanını sorgular; reddedilen: {layer!r}"
            )
        pattern = f"%{text}%"
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM working_memory
                WHERE context_json LIKE ? OR task_id LIKE ?
                ORDER BY updated_at DESC LIMIT ?
                """,
                (pattern, pattern, max(1, int(limit))),
            ).fetchall()
        return [self._row_to_record(r).to_dict() for r in rows]

    def get_context(self, workspace_key: str, budget: int) -> dict[str, Any]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM working_memory
                WHERE workspace_key = ? AND status IN ('active', 'paused')
                ORDER BY updated_at DESC LIMIT ?
                """,
                (workspace_key, max(1, min(int(budget), 50))),
            ).fetchall()
        return {
            "workspace_key": workspace_key,
            "active_tasks": [self._row_to_record(r).to_dict() for r in rows],
        }
