"""SQLite durum deposu ve atomik JSON görev artefakt yönetimi.

Amaç:
    Görev kuyruğu, atomik çift çalıştırma engeli (`try_claim_task`), lease
    tabanlı çökme kurtarma sorguları, checkpoint geçmişi ve sonuç raporlarını
    SQLite + atomik JSON dosyaları olarak kalıcı tutmak.

Çalışma Biçimi:
    `memory/duru_state.db` üzerinde WAL modunda ACID işlemler yürütür.
    JSON dosyaları geçici dosya + `os.replace` ile atomik yazılır.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from duru.core.errors import (
    BudgetExhaustedError,
    DuplicateTaskExecutionError,
    ErrorCategory,
    LeaseLostError,
)
from duru.core.models import (
    CLAIMABLE_STATUSES,
    CheckpointRecord,
    DuruPaths,
    HandoffPacket,
    TaskEnvelope,
    TaskResultReport,
    TaskStatus,
    utc_now_iso,
)
from duru.governance.redaction import redact_object, redact_text

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    dedupe_key TEXT UNIQUE,
    status TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    lease_owner TEXT,
    lease_expires_at REAL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    handoff_count INTEGER NOT NULL DEFAULT 0,
    current_provider TEXT,
    last_error_category TEXT,
    last_error_message TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    provider_id TEXT NOT NULL,
    checkpoint_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS task_plan_steps (
    parent_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    child_id TEXT PRIMARY KEY REFERENCES tasks(task_id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    dependencies TEXT NOT NULL,
    UNIQUE (parent_id, position)
);

CREATE TABLE IF NOT EXISTS task_plan_results (
    parent_id TEXT PRIMARY KEY REFERENCES tasks(task_id) ON DELETE CASCADE,
    report_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS handoffs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    handoff_version INTEGER NOT NULL,
    previous_provider TEXT NOT NULL,
    handoff_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS task_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    provider_id TEXT,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_states (
    provider_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    cooldown_until REAL,
    last_error_category TEXT,
    last_error_message TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_locks (
    workspace_key TEXT PRIMARY KEY,
    workspace_path TEXT NOT NULL,
    task_id TEXT NOT NULL,
    worker_id TEXT NOT NULL,
    acquired_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS project_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_key TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    task_id TEXT,
    entry_type TEXT NOT NULL,
    content_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_quota_snapshots (
    provider_id TEXT NOT NULL,
    account_profile_id TEXT NOT NULL,
    quota_group TEXT NOT NULL,
    bucket_id TEXT NOT NULL,
    source TEXT NOT NULL,
    window_name TEXT NOT NULL,
    remaining_fraction REAL,
    reset_at TEXT,
    evidence_status TEXT NOT NULL,
    evidence_scope TEXT NOT NULL,
    observed_at REAL NOT NULL,
    ttl_seconds INTEGER NOT NULL DEFAULT 300,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (provider_id, account_profile_id, quota_group, bucket_id, source)
);

CREATE TABLE IF NOT EXISTS working_memory (
    task_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    status TEXT NOT NULL,
    context_json TEXT NOT NULL,
    checkpoint_json TEXT,
    handoff_version INTEGER NOT NULL DEFAULT 0,
    current_provider TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    project_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    project_status TEXT NOT NULL,
    architecture_summary TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT
);

CREATE TABLE IF NOT EXISTS project_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    workspace_key TEXT NOT NULL,
    entry_type TEXT NOT NULL,
    title TEXT NOT NULL,
    content_json TEXT NOT NULL,
    related_task_id TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS episodic_experiences (
    experience_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    project_id TEXT,
    source_task_id TEXT NOT NULL,
    task_type TEXT NOT NULL DEFAULT 'general',
    outcome TEXT NOT NULL,
    error_category TEXT NOT NULL DEFAULT 'NONE',
    root_cause TEXT NOT NULL,
    method_used TEXT NOT NULL DEFAULT '',
    solution TEXT NOT NULL DEFAULT '',
    result_summary TEXT NOT NULL DEFAULT '',
    lesson TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'pending',
    superseded_by TEXT,
    dedupe_hash TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    verified_at TEXT,
    UNIQUE (workspace_key, dedupe_hash)
);

CREATE TABLE IF NOT EXISTS experience_verification_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    experience_id TEXT NOT NULL,
    workspace_key TEXT NOT NULL,
    from_status TEXT NOT NULL,
    to_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    superseded_by TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (experience_id) REFERENCES episodic_experiences(experience_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS knowledge_items (
    knowledge_id TEXT PRIMARY KEY,
    workspace_key TEXT NOT NULL,
    workspace_path TEXT NOT NULL,
    project_id TEXT,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    tags_json TEXT NOT NULL DEFAULT '[]',
    source_type TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    source_version TEXT NOT NULL DEFAULT '1.0',
    content_hash TEXT NOT NULL,
    verification_status TEXT NOT NULL DEFAULT 'pending',
    version INTEGER NOT NULL DEFAULT 1,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    verified_at TEXT,
    UNIQUE (workspace_key, content_hash)
);

CREATE TABLE IF NOT EXISTS knowledge_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    knowledge_id TEXT NOT NULL,
    workspace_key TEXT NOT NULL,
    version INTEGER NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    source_version TEXT NOT NULL,
    change_note TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (knowledge_id) REFERENCES knowledge_items(knowledge_id) ON DELETE CASCADE
);
"""


def write_json_atomic(path: Path, data: Any) -> None:
    """JSON verisini geçici dosya üzerinden atomik olarak diske yazar."""
    path.parent.mkdir(parents=True, exist_ok=True)
    sanitized = redact_object(data)
    text = json.dumps(sanitized, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def write_text_atomic(path: Path, content: str) -> None:
    """Metin verisini geçici dosya üzerinden atomik olarak diske yazar."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".txt", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(redact_text(content))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class DatabaseHandle:
    """SQLite bağlantı yöneticisi (tüm durum modülleri tarafından paylaşılır)."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(_SCHEMA_SQL)


class TaskStore:
    """Görev kuyruğu, lease/claim, checkpoint, handoff ve rapor deposu."""

    def __init__(self, paths: DuruPaths, db: DatabaseHandle) -> None:
        self._paths = paths
        self._paths.ensure_dirs()
        self._db = db

    @property
    def db(self) -> DatabaseHandle:
        return self._db

    def enqueue(
        self,
        envelope: TaskEnvelope,
        *,
        initial_status: TaskStatus = TaskStatus.QUEUED,
    ) -> str:
        """Yeni görevi kuyruğa ekler; `dedupe_key` çakışmasında mevcut görevi reddeder."""
        now = utc_now_iso()
        envelope_dict = envelope.to_dict()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if envelope.dedupe_key:
                    existing = conn.execute(
                        "SELECT task_id, status FROM tasks WHERE dedupe_key = ?",
                        (envelope.dedupe_key,),
                    ).fetchone()
                    if existing is not None:
                        raise DuplicateTaskExecutionError(
                            f"Aynı dedupe_key ({envelope.dedupe_key!r}) ile zaten görev var: "
                            f"{existing['task_id']} (durum={existing['status']})"
                        )
                conn.execute(
                    """INSERT INTO tasks (task_id, dedupe_key, status, envelope_json, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        envelope.task_id,
                        envelope.dedupe_key,
                        initial_status.value,
                        json.dumps(envelope_dict, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        write_json_atomic(
            self._paths.active_dir / f"{envelope.task_id}.json",
            {"status": initial_status.value, "envelope": envelope_dict},
        )
        return envelope.task_id

    def enqueue_plan(self, parent, children, *, initial_status: TaskStatus) -> str:
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                entries = [(parent, initial_status), *((child, TaskStatus.PENDING) for child, _ in children)]
                conn.executemany(
                    """INSERT INTO tasks (task_id, dedupe_key, status, envelope_json, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    [(task.task_id, task.dedupe_key, status.value,
                      json.dumps(task.to_dict(), ensure_ascii=False), now, now) for task, status in entries],
                )
                conn.executemany(
                    "INSERT INTO task_plan_steps (parent_id, child_id, position, dependencies) VALUES (?, ?, ?, ?)",
                    [(parent.task_id, child.task_id, pos, json.dumps(deps))
                     for pos, (child, deps) in enumerate(children)],
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise DuplicateTaskExecutionError("Plan kimliği veya dedupe_key zaten kullanılıyor.") from exc
        return parent.task_id

    def plan_children(self, parent_id: str) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """SELECT t.*, p.dependencies FROM task_plan_steps p JOIN tasks t ON t.task_id=p.child_id
                   WHERE p.parent_id=? ORDER BY p.position""", (parent_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def recent_plan_ids(self, limit: int = 20) -> list[str]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """SELECT DISTINCT p.parent_id, t.created_at
                   FROM task_plan_steps p JOIN tasks t ON t.task_id=p.parent_id
                   ORDER BY t.created_at DESC LIMIT ?""", (limit,),
            ).fetchall()
        return [row["parent_id"] for row in rows]

    def task_events(self, task_id: str, event_type: str) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """SELECT provider_id, created_at, payload_json FROM task_events
                   WHERE task_id=? AND event_type=? ORDER BY id""", (task_id, event_type),
            ).fetchall()
        return [dict(row) for row in rows]

    def task_approval_reason(self, task_id: str) -> str | None:
        events = self.task_events(task_id, "task_submitted")
        return json.loads(events[0]["payload_json"]).get("approval_reason") if events else None

    def finish_plan(self, report: TaskResultReport) -> bool:
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            result = conn.execute(
                "UPDATE tasks SET status=?, updated_at=? WHERE task_id=? AND status='PENDING'",
                (report.status.value, utc_now_iso(), report.task_id),
            )
            if result.rowcount:
                conn.execute("INSERT INTO task_plan_results VALUES (?, ?)",
                             (report.task_id, json.dumps(report.to_dict(), ensure_ascii=False)))
            conn.commit()
        return bool(result.rowcount)

    def list_tasks(
        self, *, status: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Kayıtlı görevleri en yeni tarihten eskiye doğru listeler."""
        safe_limit = max(1, min(int(limit), 500))
        with self._db.connect() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT * FROM tasks WHERE status = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (status, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            env = redact_object(json.loads(item.pop("envelope_json")))
            item["title"] = env.get("title", "")
            item["goal"] = env.get("goal", "")
            item["workspace_path"] = env.get("workspace_path", "")
            item["needs_approval"] = item["status"] == TaskStatus.NEEDS_APPROVAL.value
            results.append(item)
        return results

    def approve_task(self, task_id: str) -> bool:
        """`NEEDS_APPROVAL` durumundaki görevi onaylayarak `QUEUED` durumuna alır."""
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                UPDATE tasks SET status = CASE WHEN EXISTS (
                    SELECT 1 FROM task_plan_steps WHERE parent_id=tasks.task_id
                ) THEN 'PENDING' ELSE ? END, updated_at = ?
                WHERE task_id = ? AND status = ?
                """,
                (
                    TaskStatus.QUEUED.value,
                    utc_now_iso(),
                    task_id,
                    TaskStatus.NEEDS_APPROVAL.value,
                ),
            )
            conn.execute("COMMIT")
            return cur.rowcount == 1

    def cancel_task(self, task_id: str, *, reason: str) -> list[str]:
        """Tamamlanmamış görevi (ve ana plan ise henüz tamamlanmamış alt görevlerini) güvenli şekilde `CANCELLED` durumuna alır."""
        safe_reason = redact_text(reason or "Kullanıcı tarafından iptal edildi.")
        now = utc_now_iso()
        cancelled_ids: list[str] = []
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    """
                    UPDATE tasks
                    SET status = ?, lease_owner = NULL, lease_expires_at = NULL,
                        last_error_message = ?, updated_at = ?
                    WHERE task_id = ? AND status NOT IN (?, ?)
                    """,
                    (
                        TaskStatus.CANCELLED.value,
                        safe_reason,
                        now,
                        task_id,
                        TaskStatus.COMPLETED.value,
                        TaskStatus.CANCELLED.value,
                    ),
                )
                if cur.rowcount != 1:
                    conn.execute("COMMIT")
                    return []
                cancelled_ids.append(task_id)

                child_rows = conn.execute(
                    """
                    SELECT t.task_id
                    FROM task_plan_steps p
                    JOIN tasks t ON t.task_id = p.child_id
                    WHERE p.parent_id = ? AND t.status NOT IN (?, ?)
                    ORDER BY p.position
                    """,
                    (
                        task_id,
                        TaskStatus.COMPLETED.value,
                        TaskStatus.CANCELLED.value,
                    ),
                ).fetchall()
                for child_row in child_rows:
                    cid = str(child_row["task_id"])
                    conn.execute(
                        """
                        UPDATE tasks
                        SET status = ?, lease_owner = NULL, lease_expires_at = NULL,
                            last_error_message = ?, updated_at = ?
                        WHERE task_id = ? AND status NOT IN (?, ?)
                        """,
                        (
                            TaskStatus.CANCELLED.value,
                            safe_reason,
                            now,
                            cid,
                            TaskStatus.COMPLETED.value,
                            TaskStatus.CANCELLED.value,
                        ),
                    )
                    cancelled_ids.append(cid)
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        return cancelled_ids

    def get_handoff_history(self, task_id: str) -> list[dict[str, Any]]:
        """Bir görevin tüm `HandoffPacket` devir geçmişini kronolojik döndürür."""
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT handoff_json FROM handoffs
                WHERE task_id = ?
                ORDER BY id ASC
                """,
                (task_id,),
            ).fetchall()
        return [redact_object(json.loads(r["handoff_json"])) for r in rows]

    def get_report(self, task_id: str) -> dict[str, Any] | None:
        """Göreve ait yazılmış sonuç raporunu okur."""
        report_path = self._paths.reports_dir / f"{task_id}.report.json"
        if not report_path.is_file():
            with self._db.connect() as conn:
                result = conn.execute("SELECT report_json FROM task_plan_results WHERE parent_id=?", (task_id,)).fetchone()
            return dict(redact_object(json.loads(result["report_json"]))) if result else None
        return dict(redact_object(json.loads(report_path.read_text(encoding="utf-8"))))

    def list_all_provider_states(self) -> dict[str, dict[str, Any]]:
        """SQLite `provider_states` tablosundaki tüm sağlayıcı sağlık kayıtlarını döndürür."""
        with self._db.connect() as conn:
            rows = conn.execute("SELECT * FROM provider_states").fetchall()
        return {str(r["provider_id"]): redact_object(dict(r)) for r in rows}

    def get_task_row(self, task_id: str) -> dict[str, Any] | None:
        """Görev satırını sözlük olarak döndürür."""
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def get_envelope(self, task_id: str) -> TaskEnvelope:
        """Kayıtlı görev zarfını okur."""
        row = self.get_task_row(task_id)
        if row is None:
            raise KeyError(f"Görev bulunamadı: {task_id}")
        return TaskEnvelope.from_dict(json.loads(row["envelope_json"]))

    def try_claim_task(
        self,
        task_id: str,
        *,
        worker_id: str,
        lease_ttl_seconds: int,
        now_ts: float,
    ) -> dict[str, Any]:
        """Görevi atomik olarak `RUNNING` durumuna geçirir; çift çalıştırmayı engeller."""
        allowed = tuple(s.value for s in CLAIMABLE_STATUSES)
        placeholders = ",".join("?" for _ in allowed)
        now_iso = utc_now_iso()
        lease_expires = now_ts + lease_ttl_seconds

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    f"""
                    UPDATE tasks
                    SET status = ?, lease_owner = ?, lease_expires_at = ?, updated_at = ?
                    WHERE task_id = ? AND status IN ({placeholders})
                      AND NOT EXISTS (
                          SELECT 1 FROM task_plan_steps p JOIN tasks parent ON parent.task_id=p.parent_id
                          WHERE p.child_id=tasks.task_id AND parent.status<>'PENDING'
                      )
                    """,
                    (
                        TaskStatus.RUNNING.value,
                        worker_id,
                        lease_expires,
                        now_iso,
                        task_id,
                        *allowed,
                    ),
                )
                if cursor.rowcount != 1:
                    existing = conn.execute(
                        "SELECT status, lease_owner FROM tasks WHERE task_id = ?",
                        (task_id,),
                    ).fetchone()
                    conn.execute("ROLLBACK")
                    if existing is None:
                        raise KeyError(f"Görev bulunamadı: {task_id}")
                    raise DuplicateTaskExecutionError(
                        f"Görev '{task_id}' yeniden başlatılamaz (mevcut durum={existing['status']}, "
                        f"sahip={existing['lease_owner']})."
                    )
                row = conn.execute(
                    "SELECT * FROM tasks WHERE task_id = ?", (task_id,)
                ).fetchone()
                conn.execute("COMMIT")
                assert row is not None
                return dict(row)
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def release_claim_to_queued(self, task_id: str) -> None:
        """Çakışan workspace kilidi gibi bir durumda görevi yeniden `QUEUED` durumuna alır."""
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE tasks
                SET status = ?, lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE task_id = ?
                """,
                (TaskStatus.QUEUED.value, utc_now_iso(), task_id),
            )
            conn.execute("COMMIT")

    def renew_lease(self, task_id: str, *, worker_id: str, lease_ttl_seconds: int, now_ts: float) -> None:
        """Uzun süren adımlarda görev lease süresini uzatır."""
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE tasks
                SET lease_expires_at = ?, updated_at = ?
                WHERE task_id = ? AND lease_owner = ? AND status = ?
                """,
                (
                    now_ts + lease_ttl_seconds,
                    utc_now_iso(),
                    task_id,
                    worker_id,
                    TaskStatus.RUNNING.value,
                ),
            )
            conn.execute(
                "UPDATE workspace_locks SET expires_at=? WHERE task_id=? AND worker_id=?",
                (now_ts + lease_ttl_seconds, task_id, worker_id),
            )
            conn.execute("COMMIT")

    def update_progress(
        self,
        task_id: str,
        *,
        status: TaskStatus,
        current_provider: str | None = None,
        attempt_count: int | None = None,
        handoff_count: int | None = None,
        last_error_category: ErrorCategory | None = None,
        last_error_message: str | None = None,
        clear_lease: bool = False,
    ) -> None:
        """Görev durumunu ve sayaçları günceller."""
        fields = ["status = ?", "updated_at = ?"]
        params: list[Any] = [status.value, utc_now_iso()]

        if current_provider is not None:
            fields.append("current_provider = ?")
            params.append(current_provider)
        if attempt_count is not None:
            fields.append("attempt_count = ?")
            params.append(attempt_count)
        if handoff_count is not None:
            fields.append("handoff_count = ?")
            params.append(handoff_count)
        if last_error_category is not None:
            fields.append("last_error_category = ?")
            params.append(last_error_category.value)
        if last_error_message is not None:
            fields.append("last_error_message = ?")
            params.append(redact_text(last_error_message))
        if clear_lease:
            fields.append("lease_owner = NULL")
            fields.append("lease_expires_at = NULL")

        params.append(task_id)
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                f"UPDATE tasks SET {', '.join(fields)} WHERE task_id = ?",
                tuple(params),
            )
            conn.execute("COMMIT")

    def save_checkpoint(self, record: CheckpointRecord) -> None:
        """Görev checkpoint kaydını hem SQLite'a hem JSON dosyasına yazar."""
        payload = record.to_dict()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO checkpoints (task_id, step_index, provider_id, checkpoint_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    record.task_id,
                    record.step_index,
                    record.provider_id,
                    json.dumps(payload, ensure_ascii=False),
                    record.created_at,
                ),
            )
            conn.execute("COMMIT")

        write_json_atomic(
            self._paths.checkpoints_dir / f"{record.task_id}.latest.json",
            payload,
        )

    def get_latest_checkpoint(self, task_id: str) -> CheckpointRecord | None:
        """En güncel checkpoint kaydını döndürür."""
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT checkpoint_json FROM checkpoints
                WHERE task_id = ?
                ORDER BY id DESC LIMIT 1
                """,
                (task_id,),
            ).fetchone()
            if row is None:
                return None
            return CheckpointRecord.from_dict(json.loads(row["checkpoint_json"]))

    def save_handoff(self, packet: HandoffPacket) -> None:
        """`HandoffPacket` kaydını SQLite ve JSON dosyasına yazar."""
        payload = packet.to_dict()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO handoffs (task_id, handoff_version, previous_provider, handoff_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    packet.task_id,
                    packet.handoff_version,
                    packet.previous_provider,
                    json.dumps(payload, ensure_ascii=False),
                    packet.created_at,
                ),
            )
            conn.execute("COMMIT")

        write_json_atomic(
            self._paths.handoffs_dir / f"{packet.task_id}.v{packet.handoff_version}.json",
            payload,
        )
        write_json_atomic(
            self._paths.handoffs_dir / f"{packet.task_id}.latest.json",
            payload,
        )

    def get_latest_handoff(self, task_id: str) -> HandoffPacket | None:
        """Bir görev için üretilmiş son `HandoffPacket` nesnesini döndürür."""
        with self._db.connect() as conn:
            row = conn.execute(
                """
                SELECT handoff_json FROM handoffs
                WHERE task_id = ?
                ORDER BY id DESC LIMIT 1
                """,
                (task_id,),
            ).fetchone()
            if row is None:
                return None
            return HandoffPacket.from_dict(json.loads(row["handoff_json"]))

    def record_event(
        self,
        task_id: str,
        event_type: str,
        *,
        provider_id: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        """Görev olay geçmişini SQLite `task_events` tablosuna kaydeder."""
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO task_events (task_id, event_type, provider_id, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    event_type,
                    provider_id,
                    json.dumps(redact_object(payload or {}), ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
            conn.execute("COMMIT")

    def find_interrupted_running_tasks(
        self,
        *,
        now_ts: float,
        dead_worker_ids: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Beklenmedik kapanma sonrası yarım kalmış (`RUNNING`) görevleri listeler."""
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM tasks WHERE status = ?",
                (TaskStatus.RUNNING.value,),
            ).fetchall()

        dead = dead_worker_ids or set()
        interrupted: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            expires_at = item.get("lease_expires_at")
            owner = item.get("lease_owner")
            if (expires_at is not None and float(expires_at) <= now_ts) or (
                owner is not None and owner in dead
            ):
                interrupted.append(item)
        return interrupted

    def mark_recovered_queued(self, task_id: str) -> None:
        """Kurtarılan görevi yeniden işlenebilir `RECOVERED_QUEUED` durumuna alır."""
        self.update_progress(
            task_id,
            status=TaskStatus.RECOVERED_QUEUED,
            clear_lease=True,
        )

    def reserve_attempt(
        self,
        task_id: str,
        *,
        worker_id: str,
        max_total_attempts: int,
        now_ts: float,
        kind: str,
        provider_id: str | None = None,
        detail: str | None = None,
    ) -> int:
        """Gönderim öncesi lease ve bütçe kontrolü yaparak `attempt_count` değerini atomik artırır."""
        now_iso = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT status, lease_owner, lease_expires_at, attempt_count FROM tasks WHERE task_id = ?",
                    (task_id,),
                ).fetchone()
                if row is None:
                    raise LeaseLostError(f"Görev bulunamadı: {task_id}")
                if (
                    str(row["status"]) not in {TaskStatus.RUNNING.value, TaskStatus.PAUSED_HANDOFF.value}
                    or str(row["lease_owner"] or "") != worker_id
                    or row["lease_expires_at"] is None
                    or float(row["lease_expires_at"]) <= now_ts
                ):
                    raise LeaseLostError(
                        f"Görev lease sahipliği kaybedildi: task_id={task_id}, worker={worker_id}"
                    )
                current_attempts = int(row["attempt_count"])
                if current_attempts >= max_total_attempts:
                    raise BudgetExhaustedError(
                        f"Görev deneme bütçesi doldu ({current_attempts}/{max_total_attempts}): {task_id}"
                    )
                new_attempts = current_attempts + 1
                conn.execute(
                    "UPDATE tasks SET status = ?, attempt_count = ?, updated_at = ? WHERE task_id = ?",
                    (TaskStatus.RUNNING.value, new_attempts, now_iso, task_id),
                )
                conn.execute(
                    """
                    INSERT INTO task_events (task_id, event_type, provider_id, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        task_id,
                        "attempt_reserved",
                        provider_id,
                        json.dumps(
                            redact_object(
                                {
                                    "attempt_number": new_attempts,
                                    "max_total_attempts": max_total_attempts,
                                    "attempt_kind": kind,
                                    "detail": detail or "",
                                }
                            ),
                            ensure_ascii=False,
                        ),
                        now_iso,
                    ),
                )
                conn.execute("COMMIT")
                return new_attempts
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def save_handoff_and_advance(
        self,
        packet: HandoffPacket,
        *,
        max_handoffs: int,
        status: TaskStatus,
        current_provider: str | None = None,
        last_error_category: ErrorCategory | None = None,
        last_error_message: str | None = None,
        clear_lease: bool = False,
    ) -> tuple[bool, int]:
        """Handoff sınırını atomik denetleyerek handoff kaydını ve görev durumunu tek işlemde günceller."""
        now_iso = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT handoff_count FROM tasks WHERE task_id = ?",
                    (packet.task_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return False, 0
                current_handoffs = int(row["handoff_count"])
                if current_handoffs >= max_handoffs:
                    conn.execute("ROLLBACK")
                    return False, current_handoffs
                next_version = current_handoffs + 1
                packet.handoff_version = next_version
                payload = redact_object(packet.to_dict())
                conn.execute(
                    """
                    INSERT INTO handoffs (task_id, handoff_version, previous_provider, handoff_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        packet.task_id,
                        next_version,
                        packet.previous_provider,
                        json.dumps(payload, ensure_ascii=False),
                        now_iso,
                    ),
                )
                sets = ["status = ?", "handoff_count = ?", "updated_at = ?"]
                params: list[Any] = [status.value, next_version, now_iso]
                if current_provider is not None:
                    sets.append("current_provider = ?")
                    params.append(current_provider)
                if last_error_category is not None:
                    sets.append("last_error_category = ?")
                    params.append(last_error_category.value)
                if last_error_message is not None:
                    sets.append("last_error_message = ?")
                    params.append(redact_text(last_error_message))
                if clear_lease:
                    sets.extend(["lease_owner = NULL", "lease_expires_at = NULL"])
                params.append(packet.task_id)
                conn.execute(
                    f"UPDATE tasks SET {', '.join(sets)} WHERE task_id = ?",
                    params,
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        out_path = self._paths.handoffs_dir / f"{packet.task_id}_v{packet.handoff_version}.json"
        write_json_atomic(out_path, redact_object(packet.to_dict()))
        return True, packet.handoff_version

    def recover_interrupted_task_atomic(
        self,
        task_id: str,
        *,
        now_ts: float,
        dead_worker_ids: set[str] | None,
        max_handoffs: int,
        max_total_attempts: int,
        packet_builder: Callable[[dict[str, Any], int], HandoffPacket],
    ) -> tuple[str, dict[str, Any] | None, HandoffPacket | None]:
        """Kesintiye uğramış görevi tek transaction içinde kurtarır veya tavan dolduysa `FAILED_EXHAUSTED` yapar."""
        dead = dead_worker_ids or set()
        now_iso = utc_now_iso()
        saved_packet: HandoffPacket | None = None
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM tasks WHERE task_id = ? AND status = ?",
                    (task_id, TaskStatus.RUNNING.value),
                ).fetchone()
                if row is None:
                    conn.execute("COMMIT")
                    return "skipped", None, None
                item = dict(row)
                expires_at = item.get("lease_expires_at")
                owner = item.get("lease_owner")
                is_stale = (expires_at is not None and float(expires_at) <= now_ts) or (
                    owner is not None and owner in dead
                )
                if not is_stale:
                    conn.execute("COMMIT")
                    return "skipped", None, None

                current_handoffs = int(item["handoff_count"])
                current_attempts = int(item["attempt_count"])
                if current_handoffs >= max_handoffs or current_attempts >= max_total_attempts:
                    reason = (
                        f"Kurtarma sırasında sınır aşılmadı: handoff={current_handoffs}/{max_handoffs}, "
                        f"deneme={current_attempts}/{max_total_attempts}."
                    )
                    conn.execute(
                        """
                        UPDATE tasks
                        SET status = ?, last_error_category = ?, last_error_message = ?,
                            lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
                        WHERE task_id = ?
                        """,
                        (
                            TaskStatus.FAILED_EXHAUSTED.value,
                            ErrorCategory.RUNTIME_ERROR.value,
                            reason,
                            now_iso,
                            task_id,
                        ),
                    )
                    conn.execute("COMMIT")
                    return "exhausted", item, None

                next_version = current_handoffs + 1
                saved_packet = packet_builder(item, next_version)
                saved_packet.handoff_version = next_version
                payload = redact_object(saved_packet.to_dict())
                conn.execute(
                    """
                    INSERT INTO handoffs (task_id, handoff_version, previous_provider, handoff_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        task_id,
                        next_version,
                        saved_packet.previous_provider,
                        json.dumps(payload, ensure_ascii=False),
                        now_iso,
                    ),
                )
                conn.execute(
                    """
                    UPDATE tasks
                    SET status = ?, handoff_count = ?, last_error_category = ?,
                        last_error_message = ?, lease_owner = NULL, lease_expires_at = NULL,
                        updated_at = ?
                    WHERE task_id = ?
                    """,
                    (
                        TaskStatus.RECOVERED_QUEUED.value,
                        next_version,
                        ErrorCategory.RUNTIME_ERROR.value,
                        "Uygulama kapanışı sonrası kurtarıldı.",
                        now_iso,
                        task_id,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

        if saved_packet is not None:
            out_path = self._paths.handoffs_dir / f"{task_id}_v{saved_packet.handoff_version}.json"
            write_json_atomic(out_path, redact_object(saved_packet.to_dict()))
        return "recovered", item, saved_packet

    def upsert_quota_snapshot(
        self,
        *,
        provider_id: str,
        account_profile_id: str,
        quota_group: str,
        bucket_id: str,
        source: str,
        window_name: str,
        remaining_fraction: float | None,
        reset_at: str | None,
        evidence_status: str,
        evidence_scope: str,
        observed_at: float,
        ttl_seconds: int = 300,
    ) -> None:
        """Sağlayıcı/profil/kova/kaynak bazlı güncel kota snapshot kaydını diğer kaynakları ezmeden yazar."""
        now_iso = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO provider_quota_snapshots (
                    provider_id, account_profile_id, quota_group, bucket_id, source,
                    window_name, remaining_fraction, reset_at, evidence_status,
                    evidence_scope, observed_at, ttl_seconds, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider_id, account_profile_id, quota_group, bucket_id, source)
                DO UPDATE SET
                    window_name = excluded.window_name,
                    remaining_fraction = excluded.remaining_fraction,
                    reset_at = excluded.reset_at,
                    evidence_status = excluded.evidence_status,
                    evidence_scope = excluded.evidence_scope,
                    observed_at = excluded.observed_at,
                    ttl_seconds = excluded.ttl_seconds,
                    updated_at = excluded.updated_at
                """,
                (
                    provider_id,
                    account_profile_id,
                    quota_group,
                    bucket_id,
                    source,
                    window_name,
                    remaining_fraction,
                    reset_at,
                    evidence_status,
                    evidence_scope,
                    float(observed_at),
                    int(ttl_seconds),
                    now_iso,
                ),
            )
            conn.execute("COMMIT")

    def get_quota_snapshots(
        self,
        *,
        provider_id: str | None = None,
        account_profile_id: str | None = None,
        quota_group: str | None = None,
        bucket_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Kayıtlı kota snapshot satırlarını tüm kaynaklarıyla birlikte döndürür."""
        clauses: list[str] = []
        params: list[Any] = []
        if provider_id is not None:
            clauses.append("provider_id = ?")
            params.append(provider_id)
        if account_profile_id is not None:
            clauses.append("account_profile_id = ?")
            params.append(account_profile_id)
        if quota_group is not None:
            clauses.append("quota_group = ?")
            params.append(quota_group)
        if bucket_id is not None:
            clauses.append("bucket_id = ?")
            params.append(bucket_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._db.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM provider_quota_snapshots {where} ORDER BY observed_at DESC",
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def finalize_report(self, report: TaskResultReport) -> Path:
        """Sonuç raporunu yazar ve görev dosyasını `completed/` veya `failed/` klasörüne arşivler."""
        json_path = self._paths.reports_dir / f"{report.task_id}.report.json"
        md_path = self._paths.reports_dir / f"{report.task_id}.report.md"
        write_json_atomic(json_path, report.to_dict())
        write_text_atomic(md_path, report.to_markdown())

        target_dir = (
            self._paths.completed_dir
            if report.status == TaskStatus.COMPLETED
            else self._paths.failed_dir
        )
        envelope = self.get_envelope(report.task_id)
        write_json_atomic(
            target_dir / f"{report.task_id}.json",
            {"status": report.status.value, "envelope": envelope.to_dict(), "report": report.to_dict()},
        )
        active_file = self._paths.active_dir / f"{report.task_id}.json"
        if active_file.exists():
            active_file.unlink()
        return json_path
