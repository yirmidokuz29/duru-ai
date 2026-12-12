"""Workspace lock manager (Layer 2: data).

Uses `duru.governance.path_guard` for path normalization and boundary validation.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

from duru.core.errors import ProtectedPathError, WorkspaceBoundaryError, WorkspaceLockConflictError
from duru.data.task_store import DatabaseHandle
from duru.governance.path_guard import (
    _is_reparse_or_link,
    normalize_path,
    paths_overlap,
    validate_workspace_subpath,
    workspace_key_for,
)


class WorkspaceLockManager:
    """Çalışma alanı bazlı eşzamanlı yazma kilidi yöneticisi."""

    def __init__(
        self,
        db: DatabaseHandle,
        locks_dir: Path,
        *,
        protected_paths: tuple[str, ...] = (),
        clock: Callable[[], float],
    ) -> None:
        self._db = db
        self._locks_dir = locks_dir
        self._locks_dir.mkdir(parents=True, exist_ok=True)
        self._protected = tuple(normalize_path(p) for p in protected_paths if p)
        self._clock = clock

    def assert_not_protected(self, workspace_path: str | Path) -> str:
        """Hedef dizinin korunan yollardan biri olmadığını ve reparse point taşımadığını doğrular."""
        ws_p = Path(workspace_path)
        for part_path in (ws_p, *ws_p.parents):
            if _is_reparse_or_link(part_path):
                raise WorkspaceBoundaryError(
                    f"Çalışma alanı yolu symlink/junction/reparse point içeremez: {part_path}"
                )
        norm = normalize_path(workspace_path)
        for protected in self._protected:
            if paths_overlap(norm, protected):
                raise ProtectedPathError(
                    f"Korunan yola görev yönlendirilemez: {workspace_path} (korunan: {protected})"
                )
        return norm

    def _lock_file_path(self, workspace_key: str) -> Path:
        return self._locks_dir / f"{workspace_key}.lock"

    def acquire(
        self,
        workspace_path: str | Path,
        *,
        task_id: str,
        worker_id: str,
        ttl_seconds: int,
    ) -> str:
        """Çalışma alanı kilidi alır; aktif bir çakışma varsa `WorkspaceLockConflictError` fırlatır."""
        norm = self.assert_not_protected(workspace_path)
        key = workspace_key_for(norm)
        now = self._clock()
        expires_at = now + ttl_seconds
        lock_file = self._lock_file_path(key)

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                rows = conn.execute("SELECT * FROM workspace_locks").fetchall()
                for row in rows:
                    row_exp = float(row["expires_at"])
                    if row_exp <= now:
                        # Süresi dolmuş bayat kilidi temizle
                        stale_key = str(row["workspace_key"])
                        conn.execute(
                            "DELETE FROM workspace_locks WHERE workspace_key = ?",
                            (stale_key,),
                        )
                        stale_file = self._lock_file_path(stale_key)
                        if stale_file.exists():
                            stale_file.unlink()
                        continue

                    existing_path = str(row["workspace_path"])
                    if paths_overlap(norm, existing_path):
                        if str(row["task_id"]) == task_id and str(row["worker_id"]) == worker_id:
                            conn.execute(
                                "UPDATE workspace_locks SET expires_at = ? WHERE workspace_key = ?",
                                (expires_at, key),
                            )
                            conn.execute("COMMIT")
                            return key
                        raise WorkspaceLockConflictError(
                            f"Çalışma alanı kilit çakışması: {workspace_path} zaten "
                            f"'{row['task_id']}' görevi (worker={row['worker_id']}) tarafından kilitli."
                        )

                # Atomik dosya kilidi oluştur
                fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    payload = json.dumps(
                        {
                            "workspace_path": norm,
                            "task_id": task_id,
                            "worker_id": worker_id,
                            "expires_at": expires_at,
                        }
                    )
                    os.write(fd, payload.encode("utf-8"))
                finally:
                    os.close(fd)

                conn.execute(
                    """
                    INSERT INTO workspace_locks (
                        workspace_key, workspace_path, task_id, worker_id, acquired_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (key, norm, task_id, worker_id, now, expires_at),
                )
                conn.execute("COMMIT")
                return key
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def release(self, workspace_path: str | Path, *, task_id: str, worker_id: str) -> None:
        """Göreve ait çalışma alanı kilidini serbest bırakır."""
        norm = normalize_path(workspace_path)
        key = workspace_key_for(norm)
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            removed = conn.execute(
                "DELETE FROM workspace_locks WHERE workspace_key = ? AND task_id = ? AND worker_id = ?",
                (key, task_id, worker_id),
            )
            if removed.rowcount:
                self._lock_file_path(key).unlink(missing_ok=True)
            conn.execute("COMMIT")

    def release_stale_locks(self, *, dead_worker_ids: set[str] | None = None) -> int:
        """Süresi dolmuş veya ölü worker'a ait kilitleri temizler."""
        now = self._clock()
        dead = dead_worker_ids or set()
        removed = 0
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute("SELECT * FROM workspace_locks").fetchall()
            for row in rows:
                if float(row["expires_at"]) <= now or str(row["worker_id"]) in dead:
                    key = str(row["workspace_key"])
                    conn.execute(
                        "DELETE FROM workspace_locks WHERE workspace_key = ?",
                        (key,),
                    )
                    lock_file = self._lock_file_path(key)
                    if lock_file.exists():
                        lock_file.unlink()
                    removed += 1
            conn.execute("COMMIT")
        return removed
