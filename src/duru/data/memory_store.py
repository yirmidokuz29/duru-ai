"""Ortak proje hafızası (Shared Project Memory) modülü.

Amaç:
    Aynı proje üzerinde farklı zamanlarda veya farklı sağlayıcılar tarafından
    yürütülen görevlerin kararlarını, özetlerini ve bilinen dosya envanterini
    kalıcı biçimde paylaşmak.

Çalışma Biçimi:
    Kayıtları SQLite `project_memory` tablosunda ve okunabilir özet olarak
    `memory/project_memory.json` dosyasında tutar; tüm içerikler yazılmadan
    önce sır maskelemesinden geçirilir.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from duru.data.lock_manager import normalize_path, workspace_key_for
from duru.core.models import utc_now_iso
from duru.governance.redaction import redact_object
from duru.data.task_store import DatabaseHandle, write_json_atomic


class ProjectMemoryStore:
    """Proje bazlı kalıcı ortak hafıza deposu."""

    def __init__(self, db: DatabaseHandle, json_snapshot_path: Path) -> None:
        self._db = db
        self._snapshot_path = json_snapshot_path

    def record(
        self,
        workspace_path: str | Path,
        *,
        entry_type: str,
        content: dict[str, Any],
        task_id: str | None = None,
    ) -> None:
        """Proje hafızasına sırları maskelenmiş yeni bir kayıt ekler."""
        norm = normalize_path(workspace_path)
        key = workspace_key_for(norm)
        cleaned = redact_object(content)
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO project_memory (
                    workspace_key, workspace_path, task_id, entry_type, content_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    norm,
                    task_id,
                    entry_type,
                    json.dumps(cleaned, ensure_ascii=False),
                    now,
                ),
            )
            conn.execute("COMMIT")
        self._export_snapshot()

    def get_snapshot(self, workspace_path: str | Path, *, limit: int = 10) -> dict[str, Any]:
        """Hedef proje için en güncel ortak hafıza özetini döndürür."""
        norm = normalize_path(workspace_path)
        key = workspace_key_for(norm)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT task_id, entry_type, content_json, created_at
                FROM project_memory
                WHERE workspace_key = ?
                ORDER BY id DESC LIMIT ?
                """,
                (key, limit),
            ).fetchall()

        entries = [
            {
                "task_id": row["task_id"],
                "entry_type": row["entry_type"],
                "content": json.loads(row["content_json"]),
                "created_at": row["created_at"],
            }
            for row in reversed(rows)
        ]
        known_files: list[str] = []
        seen_files: set[str] = set()
        for entry in entries:
            for file_path in entry["content"].get("touched_files", []):
                if file_path not in seen_files:
                    seen_files.add(file_path)
                    known_files.append(file_path)

        return {
            "workspace_path": norm,
            "recent_entries": entries,
            "known_files": known_files,
        }

    def _export_snapshot(self) -> None:
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT workspace_path, task_id, entry_type, content_json, created_at
                FROM project_memory
                ORDER BY id ASC
                """
            ).fetchall()
        grouped: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            ws = str(row["workspace_path"])
            grouped.setdefault(ws, []).append(
                {
                    "task_id": row["task_id"],
                    "entry_type": row["entry_type"],
                    "content": json.loads(row["content_json"]),
                    "created_at": row["created_at"],
                }
            )
        write_json_atomic(self._snapshot_path, grouped)
