"""Faz 3.2.2 — Project Memory Foundation (`duru.data.project_memory`).

Amaç:
    Projelere ait kalıcı bağlamı, mimari kararları, açık işleri, tamamlanan
    aşamaları ve kontrollü Working Memory ilişkilerini mevcut SQLite
    (`DatabaseHandle`) üzerinde `workspace_key` izolasyonu ve sır maskeleme
    (`redaction`) ile güvenli biçimde yönetmek.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import utc_now_iso
from duru.data.task_store import DatabaseHandle
from duru.data.working_memory import WorkingMemoryRecord
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object, redact_text

_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_ALLOWED_ENTRY_TYPES = frozenset({"decision", "open_item", "milestone", "task_link", "archive_event"})


class ProjectMemoryError(DuruError):
    """Project Memory katmanı genel hatası."""


class ProjectMemoryIsolationError(ProjectMemoryError):
    """Başka bir workspace'e ait Project Memory kaydına yetkisiz erişim hatası."""


class ProjectStatus(StrEnum):
    """Proje yaşam döngüsü durumları."""

    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    ARCHIVED = "archived"


def _validate_project_id(project_id: str) -> str:
    if not isinstance(project_id, str) or not _PROJECT_ID_RE.match(project_id.strip()):
        raise ValueError(f"Geçersiz project_id: {project_id!r}")
    return project_id.strip()


def _validate_non_empty_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} boş olamaz.")
    return redact_text(value.strip())


@dataclass(frozen=True)
class ProjectRecord:
    """Tek bir projenin kalıcı hafıza kaydı."""

    project_id: str
    workspace_key: str
    workspace_path: str
    project_name: str
    description: str
    project_status: ProjectStatus
    architecture_summary: str
    metadata: dict[str, Any]
    created_at: str
    updated_at: str
    archived_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "project_id": self.project_id,
                    "workspace_key": self.workspace_key,
                    "workspace_path": self.workspace_path,
                    "project_name": self.project_name,
                    "description": self.description,
                    "project_status": self.project_status.value,
                    "architecture_summary": self.architecture_summary,
                    "metadata": dict(self.metadata),
                    "created_at": self.created_at,
                    "updated_at": self.updated_at,
                    "archived_at": self.archived_at,
                }
            )
        )


@dataclass(frozen=True)
class ProjectEntryRecord:
    """Projeye ait karar, açık iş, aşama veya Working Memory ilişki kaydı."""

    entry_id: int
    project_id: str
    workspace_key: str
    entry_type: str
    title: str
    content: dict[str, Any]
    related_task_id: str | None
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "entry_id": self.entry_id,
                    "project_id": self.project_id,
                    "workspace_key": self.workspace_key,
                    "entry_type": self.entry_type,
                    "title": self.title,
                    "content": dict(self.content),
                    "related_task_id": self.related_task_id,
                    "created_at": self.created_at,
                }
            )
        )


class ProjectMemoryV2Store:
    """SQLite destekli, `workspace_key` izole Project Memory deposu (`MemoryStoreProtocol` uyumlu)."""

    def __init__(self, db: DatabaseHandle) -> None:
        self._db = db

    @staticmethod
    def _row_to_project(row: Any) -> ProjectRecord:
        try:
            meta = json.loads(row["metadata_json"])
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
        return ProjectRecord(
            project_id=str(row["project_id"]),
            workspace_key=str(row["workspace_key"]),
            workspace_path=str(row["workspace_path"]),
            project_name=str(row["project_name"]),
            description=str(row["description"]),
            project_status=ProjectStatus(str(row["project_status"])),
            architecture_summary=str(row["architecture_summary"]),
            metadata=meta,
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            archived_at=row["archived_at"],
        )

    @staticmethod
    def _row_to_entry(row: Any) -> ProjectEntryRecord:
        try:
            content = json.loads(row["content_json"])
            if not isinstance(content, dict):
                content = {}
        except Exception:
            content = {}
        return ProjectEntryRecord(
            entry_id=int(row["id"]),
            project_id=str(row["project_id"]),
            workspace_key=str(row["workspace_key"]),
            entry_type=str(row["entry_type"]),
            title=str(row["title"]),
            content=content,
            related_task_id=row["related_task_id"],
            created_at=str(row["created_at"]),
        )

    def _require_isolated_project(self, conn: Any, project_id: str, workspace_key: str) -> Any:
        row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (project_id,)).fetchone()
        if row is None:
            return None
        if str(row["workspace_key"]) != workspace_key:
            raise ProjectMemoryIsolationError(
                f"Yetkisiz erişim: project_id={project_id!r} bu workspace'e ait değil."
            )
        return row

    @staticmethod
    def _require_not_archived(row: Any) -> None:
        if str(row["project_status"]) == ProjectStatus.ARCHIVED.value:
            raise ProjectMemoryError(
                f"Arşivlenmiş proje aktif olarak değiştirilemez: {row['project_id']!r}"
            )

    def create_project(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        project_name: str,
        description: str = "",
        architecture_summary: str = "",
        project_status: ProjectStatus = ProjectStatus.ACTIVE,
        metadata: dict[str, Any] | None = None,
    ) -> ProjectRecord:
        pid = _validate_project_id(project_id)
        name = _validate_non_empty_text(project_name, "project_name")
        if project_status == ProjectStatus.ARCHIVED:
            raise ValueError("Yeni proje doğrudan ARCHIVED durumunda oluşturulamaz.")
        norm = normalize_path(workspace_path)
        ws_key = workspace_key_for(norm)
        clean_desc = redact_text(description or "")
        clean_arch = redact_text(architecture_summary or "")
        clean_meta = redact_object(dict(metadata or {}))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = self._require_isolated_project(conn, pid, ws_key)
            if existing is not None:
                conn.execute("ROLLBACK")
                raise ProjectMemoryError(f"Proje zaten mevcut: {pid}")
            conn.execute(
                """
                INSERT INTO projects (
                    project_id, workspace_key, workspace_path, project_name,
                    description, project_status, architecture_summary,
                    metadata_json, created_at, updated_at, archived_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    pid,
                    ws_key,
                    norm,
                    name,
                    clean_desc,
                    project_status.value,
                    clean_arch,
                    json.dumps(clean_meta, ensure_ascii=False),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM projects WHERE project_id = ?", (pid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_project(row)

    def get_project(self, project_id: str, workspace_path: str | Path) -> ProjectRecord | None:
        pid = _validate_project_id(project_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            row = self._require_isolated_project(conn, pid, ws_key)
            return self._row_to_project(row) if row is not None else None

    def list_projects(
        self, workspace_path: str | Path, *, include_archived: bool = False
    ) -> list[ProjectRecord]:
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            if include_archived:
                rows = conn.execute(
                    "SELECT * FROM projects WHERE workspace_key = ? ORDER BY updated_at DESC",
                    (ws_key,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM projects
                    WHERE workspace_key = ? AND project_status != 'archived'
                    ORDER BY updated_at DESC
                    """,
                    (ws_key,),
                ).fetchall()
        return [self._row_to_project(r) for r in rows]

    def update_project(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        project_name: str | None = None,
        description: str | None = None,
        architecture_summary: str | None = None,
        project_status: ProjectStatus | None = None,
        metadata_updates: dict[str, Any] | None = None,
    ) -> ProjectRecord:
        pid = _validate_project_id(project_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        if project_status == ProjectStatus.ARCHIVED:
            raise ValueError("Projeyi arşivlemek için archive_project() kullanılmalıdır.")
        clean_name = (
            _validate_non_empty_text(project_name, "project_name")
            if project_name is not None
            else None
        )
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_project(conn, pid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                raise ProjectMemoryError(f"Proje bulunamadı: {pid}")
            self._require_not_archived(row)
            current = self._row_to_project(row)
            merged_meta = dict(current.metadata)
            if metadata_updates:
                merged_meta.update(redact_object(dict(metadata_updates)))

            conn.execute(
                """
                UPDATE projects
                SET project_name = ?,
                    description = ?,
                    architecture_summary = ?,
                    project_status = ?,
                    metadata_json = ?,
                    updated_at = ?
                WHERE project_id = ? AND workspace_key = ?
                """,
                (
                    clean_name if clean_name is not None else current.project_name,
                    redact_text(description) if description is not None else current.description,
                    (
                        redact_text(architecture_summary)
                        if architecture_summary is not None
                        else current.architecture_summary
                    ),
                    (project_status or current.project_status).value,
                    json.dumps(merged_meta, ensure_ascii=False),
                    now,
                    pid,
                    ws_key,
                ),
            )
            updated = conn.execute("SELECT * FROM projects WHERE project_id = ?", (pid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_project(updated)

    def _add_entry(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        entry_type: str,
        title: str,
        content: dict[str, Any],
        related_task_id: str | None = None,
        allow_archived: bool = False,
    ) -> ProjectEntryRecord:
        pid = _validate_project_id(project_id)
        if entry_type not in _ALLOWED_ENTRY_TYPES:
            raise ValueError(f"Geçersiz entry_type: {entry_type!r}")
        clean_title = _validate_non_empty_text(title, "title")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        cleaned_content = redact_object(dict(content))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_project(conn, pid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                raise ProjectMemoryError(f"Proje bulunamadı: {pid}")
            if not allow_archived:
                self._require_not_archived(row)
            cur = conn.execute(
                """
                INSERT INTO project_entries (
                    project_id, workspace_key, entry_type, title,
                    content_json, related_task_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    ws_key,
                    entry_type,
                    clean_title,
                    json.dumps(cleaned_content, ensure_ascii=False),
                    related_task_id,
                    now,
                ),
            )
            conn.execute(
                "UPDATE projects SET updated_at = ? WHERE project_id = ? AND workspace_key = ?",
                (now, pid, ws_key),
            )
            entry_row = conn.execute(
                "SELECT * FROM project_entries WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            conn.execute("COMMIT")
            return self._row_to_entry(entry_row)

    def record_decision(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        title: str,
        decision: str,
        rationale: str = "",
        related_task_id: str | None = None,
    ) -> ProjectEntryRecord:
        return self._add_entry(
            project_id,
            workspace_path,
            entry_type="decision",
            title=title,
            content={"decision": decision, "rationale": rationale},
            related_task_id=related_task_id,
        )

    def record_open_item(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        title: str,
        details: str = "",
        priority: str = "normal",
        related_task_id: str | None = None,
    ) -> ProjectEntryRecord:
        return self._add_entry(
            project_id,
            workspace_path,
            entry_type="open_item",
            title=title,
            content={"details": details, "priority": priority, "status": "open"},
            related_task_id=related_task_id,
        )

    def record_milestone(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        title: str,
        summary: str = "",
        related_task_id: str | None = None,
    ) -> ProjectEntryRecord:
        return self._add_entry(
            project_id,
            workspace_path,
            entry_type="milestone",
            title=title,
            content={"summary": summary, "status": "completed"},
            related_task_id=related_task_id,
        )

    def link_working_memory(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        working_record: WorkingMemoryRecord,
        summary: str,
    ) -> ProjectEntryRecord:
        """Working Memory kaydını projeye kontrollü biçimde bağlar (ham bağlam kopyalanmaz)."""
        ws_key = workspace_key_for(normalize_path(workspace_path))
        if working_record.workspace_key != ws_key:
            raise ProjectMemoryIsolationError(
                f"Farklı workspace'e ait Working Memory ({working_record.task_id}) projeye bağlanamaz."
            )
        return self._add_entry(
            project_id,
            workspace_path,
            entry_type="task_link",
            title=f"Task {working_record.task_id}",
            content={
                "summary": summary,
                "task_status": working_record.status.value,
                "handoff_version": working_record.handoff_version,
            },
            related_task_id=working_record.task_id,
        )

    def get_project_history(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        entry_type: str | None = None,
        limit: int = 50,
    ) -> list[ProjectEntryRecord]:
        pid = _validate_project_id(project_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            row = self._require_isolated_project(conn, pid, ws_key)
            if row is None:
                raise ProjectMemoryError(f"Proje bulunamadı: {pid}")
            if entry_type is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM project_entries
                    WHERE project_id = ? AND workspace_key = ? AND entry_type = ?
                    ORDER BY id ASC LIMIT ?
                    """,
                    (pid, ws_key, entry_type, max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM project_entries
                    WHERE project_id = ? AND workspace_key = ?
                    ORDER BY id ASC LIMIT ?
                    """,
                    (pid, ws_key, max(1, int(limit))),
                ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def archive_project(
        self, project_id: str, workspace_path: str | Path, *, reason: str = ""
    ) -> ProjectRecord:
        pid = _validate_project_id(project_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_project(conn, pid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                raise ProjectMemoryError(f"Proje bulunamadı: {pid}")
            conn.execute(
                """
                UPDATE projects
                SET project_status = ?, updated_at = ?, archived_at = ?
                WHERE project_id = ? AND workspace_key = ?
                """,
                (ProjectStatus.ARCHIVED.value, now, now, pid, ws_key),
            )
            conn.execute(
                """
                INSERT INTO project_entries (
                    project_id, workspace_key, entry_type, title,
                    content_json, related_task_id, created_at
                ) VALUES (?, ?, 'archive_event', 'Proje Arşivlendi', ?, NULL, ?)
                """,
                (
                    pid,
                    ws_key,
                    json.dumps(redact_object({"action": "archive", "reason": reason}), ensure_ascii=False),
                    now,
                ),
            )
            updated = conn.execute("SELECT * FROM projects WHERE project_id = ?", (pid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_project(updated)

    def restore_project(
        self,
        project_id: str,
        workspace_path: str | Path,
        *,
        target_status: ProjectStatus = ProjectStatus.ACTIVE,
    ) -> ProjectRecord:
        if target_status == ProjectStatus.ARCHIVED:
            raise ValueError("Geri yükleme hedef durumu ARCHIVED olamaz.")
        pid = _validate_project_id(project_id)
        ws_key = workspace_key_for(normalize_path(workspace_path))
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_isolated_project(conn, pid, ws_key)
            if row is None:
                conn.execute("ROLLBACK")
                raise ProjectMemoryError(f"Proje bulunamadı: {pid}")
            if str(row["project_status"]) != ProjectStatus.ARCHIVED.value:
                conn.execute("ROLLBACK")
                raise ProjectMemoryError(f"Proje arşivli değil: {pid}")
            conn.execute(
                """
                UPDATE projects
                SET project_status = ?, updated_at = ?, archived_at = NULL
                WHERE project_id = ? AND workspace_key = ?
                """,
                (target_status.value, now, pid, ws_key),
            )
            conn.execute(
                """
                INSERT INTO project_entries (
                    project_id, workspace_key, entry_type, title,
                    content_json, related_task_id, created_at
                ) VALUES (?, ?, 'archive_event', 'Proje Geri Yüklendi', ?, NULL, ?)
                """,
                (
                    pid,
                    ws_key,
                    json.dumps({"action": "restore", "target_status": target_status.value}, ensure_ascii=False),
                    now,
                ),
            )
            updated = conn.execute("SELECT * FROM projects WHERE project_id = ?", (pid,)).fetchone()
            conn.execute("COMMIT")
            return self._row_to_project(updated)

    # ------------------------------------------------------------------
    # MemoryStoreProtocol implementation (Project layer only; AI-Memory V2 read-only)
    # ------------------------------------------------------------------

    def put(self, layer: str, key: str, payload: dict[str, Any], tags: tuple[str, ...] = ()) -> None:
        if layer != "project":
            raise ProjectMemoryError(
                f"ProjectMemoryV2Store yalnızca 'project' katmanını kabul eder; reddedilen: {layer!r}"
            )
        ws_path = payload.get("workspace_path")
        if not ws_path:
            raise ValueError("ProjectMemoryV2Store.put için payload['workspace_path'] zorunludur.")
        existing = self.get_project(key, ws_path)
        meta = dict(payload.get("metadata", {}))
        if tags:
            meta["tags"] = list(tags)
        if existing is None:
            self.create_project(
                key,
                ws_path,
                project_name=str(payload.get("project_name", key)),
                description=str(payload.get("description", "")),
                architecture_summary=str(payload.get("architecture_summary", "")),
                metadata=meta,
            )
        else:
            self.update_project(
                key,
                ws_path,
                project_name=payload.get("project_name"),
                description=payload.get("description"),
                architecture_summary=payload.get("architecture_summary"),
                metadata_updates=meta if meta else None,
            )

    def query(self, layer: str, text: str, limit: int = 10) -> list[dict[str, Any]]:
        if layer != "project":
            raise ProjectMemoryError(
                f"ProjectMemoryV2Store yalnızca 'project' katmanını sorgular; reddedilen: {layer!r}"
            )
        pattern = f"%{text}%"
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM projects
                WHERE project_status != 'archived'
                  AND (project_name LIKE ? OR description LIKE ? OR architecture_summary LIKE ? OR project_id LIKE ?)
                ORDER BY updated_at DESC LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, max(1, int(limit))),
            ).fetchall()
        return [self._row_to_project(r).to_dict() for r in rows]

    def get_context(self, workspace_key: str, budget: int) -> dict[str, Any]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM projects
                WHERE workspace_key = ? AND project_status != 'archived'
                ORDER BY updated_at DESC LIMIT ?
                """,
                (workspace_key, max(1, min(int(budget), 50))),
            ).fetchall()
        return {
            "workspace_key": workspace_key,
            "active_projects": [self._row_to_project(r).to_dict() for r in rows],
        }
