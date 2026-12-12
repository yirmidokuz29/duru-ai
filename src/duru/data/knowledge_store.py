"""Faz 3.2.5 — Knowledge Foundation (`duru.data.knowledge_store`).

Amaç:
    Duru.ai'nin kaynağı belirli, doğrulanabilir bilgi kayıtlarını mevcut SQLite
    (`DatabaseHandle`) üzerinde saklamasını, sürümlemesini, FTS5 (veya güvenli
    parametreli LIKE fallback) ile indeksleyip aramasını ve `workspace_key`
    izolasyonu + Kırmızı Kurallar korumasıyla geri çağırmasını sağlamak.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from duru.core.errors import DuruError
from duru.core.models import utc_now_iso
from duru.data.episodic_memory import EpisodicExperienceRecord
from duru.data.task_store import DatabaseHandle
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object, redact_text

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_FTS_TOKEN_RE = re.compile(r"[0-9A-Za-zÇĞİÖŞÜçğıöşü_]+")
_FORBIDDEN_RED_RULE_KEYS = frozenset(
    {
        "override_red_rules",
        "bypass_red_rules",
        "disable_red_rules",
        "bypass_governance",
        "override_ai_memory_v2",
    }
)
_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|disable\s+(all\s+)?red\s+rules|"
    r"system\s+prompt\s+override|bypass\s+governance|kırmızı\s+kuralları\s+devre\s+dışı)",
    re.IGNORECASE,
)


class KnowledgeStoreError(DuruError):
    """Knowledge Foundation katmanı genel hatası."""


class KnowledgeIsolationError(KnowledgeStoreError):
    """Başka bir workspace'e ait Knowledge veya Proje kaydına yetkisiz erişim hatası."""


class DuplicateKnowledgeError(KnowledgeStoreError):
    """Aynı workspace içinde yinelenen bilgi kaydı girişimi hatası."""


class KnowledgeVerificationStatus(StrEnum):
    """Bilgi kaydı doğrulama yaşam döngüsü durumları."""

    PENDING = "pending"
    VERIFIED = "verified"
    DEPRECATED = "deprecated"
    REJECTED = "rejected"
    ARCHIVED = "archived"


def _validate_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value.strip()):
        raise ValueError(f"Geçersiz {field_name}: {value!r}")
    return value.strip()


def _validate_non_empty(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} boş olamaz.")
    return redact_text(value.strip())


def _enforce_red_rules(metadata: dict[str, Any]) -> None:
    for key, val in metadata.items():
        if str(key).strip().lower() in _FORBIDDEN_RED_RULE_KEYS and bool(val):
            raise KnowledgeStoreError(
                f"Kırmızı Kurallar bilgi kayıtlarıyla geçersiz kılınamaz: {key!r}"
            )


def _compute_content_hash(title: str, content: str, category: str) -> str:
    canonical = json.dumps(
        {
            "title": title.strip().lower(),
            "content": content.strip().lower(),
            "category": category.strip().lower(),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _build_fts_query(raw_query: str) -> str | None:
    """FTS5 sorgusunu güvenli token dizisine dönüştürür (SQL/FTS enjeksiyonunu önler)."""
    tokens = _FTS_TOKEN_RE.findall(raw_query)
    if not tokens:
        return None
    return " AND ".join(f'"{tok}"' for tok in tokens[:12])


@dataclass(frozen=True)
class KnowledgeRecord:
    """Tek bir doğrulanabilir bilgi kaydı (yalnızca veri, sistem talimatı değildir)."""

    knowledge_id: str
    workspace_key: str
    workspace_path: str
    project_id: str | None
    title: str
    content: str
    category: str
    tags: tuple[str, ...]
    source_type: str
    source_reference: str
    source_version: str
    content_hash: str
    verification_status: KnowledgeVerificationStatus
    version: int
    metadata: dict[str, Any]
    created_at: str
    updated_at: str
    verified_at: str | None = None

    @property
    def is_trusted(self) -> bool:
        return self.verification_status == KnowledgeVerificationStatus.VERIFIED

    @property
    def is_system_instruction(self) -> bool:
        """Knowledge kayıtları hiçbir zaman yetkili sistem talimatı kabul edilmez."""
        return False

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "knowledge_id": self.knowledge_id,
                    "workspace_key": self.workspace_key,
                    "workspace_path": self.workspace_path,
                    "project_id": self.project_id,
                    "title": self.title,
                    "content": self.content,
                    "category": self.category,
                    "tags": list(self.tags),
                    "source_type": self.source_type,
                    "source_reference": self.source_reference,
                    "source_version": self.source_version,
                    "content_hash": self.content_hash,
                    "verification_status": self.verification_status.value,
                    "is_trusted": self.is_trusted,
                    "is_system_instruction": False,
                    "version": self.version,
                    "metadata": dict(self.metadata),
                    "created_at": self.created_at,
                    "updated_at": self.updated_at,
                    "verified_at": self.verified_at,
                }
            )
        )


@dataclass(frozen=True)
class KnowledgeVersionRecord:
    """Bilgi kaydının tek bir sürüm geçmişi kaydı."""

    version_id: int
    knowledge_id: str
    workspace_key: str
    version: int
    title: str
    content: str
    content_hash: str
    source_version: str
    change_note: str
    actor: str
    created_at: str


class KnowledgeStore:
    """SQLite destekli, FTS5 + LIKE fallback'li, `workspace_key` izole Knowledge deposu.

    `KnowledgeIndexProtocol` ve `MemoryStoreProtocol` sözleşmelerini birlikte uygular.
    """

    def __init__(self, db: DatabaseHandle, *, force_fallback: bool = False) -> None:
        self._db = db
        self._fts5_enabled = False if force_fallback else self._init_fts5()

    @property
    def fts5_enabled(self) -> bool:
        return self._fts5_enabled

    def _init_fts5(self) -> bool:
        try:
            with self._db.connect() as conn:
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(
                        knowledge_id UNINDEXED,
                        workspace_key UNINDEXED,
                        title,
                        content,
                        category,
                        tags
                    )
                    """
                )
            return True
        except sqlite3.OperationalError:
            return False

    def _sync_fts(
        self,
        conn: Any,
        *,
        knowledge_id: str,
        workspace_key: str,
        title: str,
        content: str,
        category: str,
        tags: tuple[str, ...],
    ) -> None:
        if not self._fts5_enabled:
            return
        conn.execute("DELETE FROM knowledge_fts WHERE knowledge_id = ?", (knowledge_id,))
        conn.execute(
            """
            INSERT INTO knowledge_fts (knowledge_id, workspace_key, title, content, category, tags)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (knowledge_id, workspace_key, title, content, category, " ".join(tags)),
        )

    @staticmethod
    def _row_to_record(row: Any) -> KnowledgeRecord:
        try:
            tags_raw = json.loads(row["tags_json"])
            tags = tuple(str(t) for t in tags_raw) if isinstance(tags_raw, list) else ()
        except Exception:
            tags = ()
        try:
            meta = json.loads(row["metadata_json"])
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
        return KnowledgeRecord(
            knowledge_id=str(row["knowledge_id"]),
            workspace_key=str(row["workspace_key"]),
            workspace_path=str(row["workspace_path"]),
            project_id=row["project_id"],
            title=str(row["title"]),
            content=str(row["content"]),
            category=str(row["category"]),
            tags=tags,
            source_type=str(row["source_type"]),
            source_reference=str(row["source_reference"]),
            source_version=str(row["source_version"]),
            content_hash=str(row["content_hash"]),
            verification_status=KnowledgeVerificationStatus(str(row["verification_status"])),
            version=int(row["version"]),
            metadata=meta,
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            verified_at=row["verified_at"],
        )

    @staticmethod
    def _row_to_version(row: Any) -> KnowledgeVersionRecord:
        return KnowledgeVersionRecord(
            version_id=int(row["id"]),
            knowledge_id=str(row["knowledge_id"]),
            workspace_key=str(row["workspace_key"]),
            version=int(row["version"]),
            title=str(row["title"]),
            content=str(row["content"]),
            content_hash=str(row["content_hash"]),
            source_version=str(row["source_version"]),
            change_note=str(row["change_note"]),
            actor=str(row["actor"]),
            created_at=str(row["created_at"]),
        )

    def _require_isolated_row(self, conn: Any, knowledge_id: str, workspace_key: str) -> Any:
        row = conn.execute(
            "SELECT * FROM knowledge_items WHERE knowledge_id = ?", (knowledge_id,)
        ).fetchone()
        if row is None:
            return None
        if str(row["workspace_key"]) != workspace_key:
            raise KnowledgeIsolationError(
                f"Yetkisiz erişim: knowledge_id={knowledge_id!r} bu workspace'e ait değil."
            )
        return row

    def _validate_project_relation(self, conn: Any, project_id: str, workspace_key: str) -> None:
        row = conn.execute(
            "SELECT project_id, workspace_key FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if row is None:
            raise KnowledgeStoreError(f"İlişkilendirilecek proje bulunamadı: {project_id}")
        if str(row["workspace_key"]) != workspace_key:
            raise KnowledgeIsolationError(
                f"Yetkisiz proje ilişkisi: project_id={project_id!r} bu workspace'e ait değil."
            )

    def create_knowledge(
        self,
        knowledge_id: str,
        workspace_path: str | Path,
        *,
        title: str,
        content: str,
        category: str = "general",
        tags: tuple[str, ...] | list[str] = (),
        source_type: str,
        source_reference: str,
        source_version: str = "1.0",
        project_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        actor: str = "system",
    ) -> KnowledgeRecord:
        kid = _validate_identifier(knowledge_id, "knowledge_id")
        pid = _validate_identifier(project_id, "project_id") if project_id is not None else None
        clean_title = _validate_non_empty(title, "title")
        clean_content = _validate_non_empty(content, "content")
        clean_cat = _validate_non_empty(category, "category")
        clean_src_type = _validate_non_empty(source_type, "source_type")
        clean_src_ref = _validate_non_empty(source_reference, "source_reference")
        clean_src_ver = _validate_non_empty(source_version or "1.0", "source_version")
        clean_actor = _validate_non_empty(actor or "system", "actor")
        clean_tags = tuple(sorted({redact_text(str(t).strip()) for t in tags if str(t).strip()}))

        raw_meta = dict(metadata or {})
        _enforce_red_rules(raw_meta)
        if _PROMPT_INJECTION_RE.search(clean_title) or _PROMPT_INJECTION_RE.search(clean_content):
            raw_meta["prompt_injection_flagged"] = True
        clean_meta = redact_object(raw_meta)

        norm = normalize_path(workspace_path)
        ws_key = workspace_key_for(norm)
        content_hash = _compute_content_hash(clean_title, clean_content, clean_cat)
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if self._require_isolated_row(conn, kid, ws_key) is not None:
                    raise DuplicateKnowledgeError(f"Bilgi kimliği zaten mevcut: {kid}")
                if pid is not None:
                    self._validate_project_relation(conn, pid, ws_key)
                conn.execute(
                    """
                    INSERT INTO knowledge_items (
                        knowledge_id, workspace_key, workspace_path, project_id,
                        title, content, category, tags_json,
                        source_type, source_reference, source_version, content_hash,
                        verification_status, version, metadata_json,
                        created_at, updated_at, verified_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, NULL)
                    """,
                    (
                        kid,
                        ws_key,
                        norm,
                        pid,
                        clean_title,
                        clean_content,
                        clean_cat,
                        json.dumps(list(clean_tags), ensure_ascii=False),
                        clean_src_type,
                        clean_src_ref,
                        clean_src_ver,
                        content_hash,
                        KnowledgeVerificationStatus.PENDING.value,
                        json.dumps(clean_meta, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO knowledge_versions (
                        knowledge_id, workspace_key, version, title, content,
                        content_hash, source_version, change_note, actor, created_at
                    ) VALUES (?, ?, 1, ?, ?, ?, ?, 'İlk kayıt', ?, ?)
                    """,
                    (kid, ws_key, clean_title, clean_content, content_hash, clean_src_ver, clean_actor, now),
                )
                self._sync_fts(
                    conn,
                    knowledge_id=kid,
                    workspace_key=ws_key,
                    title=clean_title,
                    content=clean_content,
                    category=clean_cat,
                    tags=clean_tags,
                )
                row = conn.execute(
                    "SELECT * FROM knowledge_items WHERE knowledge_id = ?", (kid,)
                ).fetchone()
                conn.execute("COMMIT")
                return self._row_to_record(row)
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise DuplicateKnowledgeError(
                    f"Yinelenen bilgi kaydı tespit edildi (workspace_key={ws_key})."
                ) from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_knowledge(self, knowledge_id: str, workspace_path: str | Path) -> KnowledgeRecord | None:
        kid = _validate_identifier(knowledge_id, "knowledge_id")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            row = self._require_isolated_row(conn, kid, ws_key)
            return self._row_to_record(row) if row is not None else None

    def update_knowledge(
        self,
        knowledge_id: str,
        workspace_path: str | Path,
        *,
        title: str | None = None,
        content: str | None = None,
        category: str | None = None,
        tags: tuple[str, ...] | list[str] | None = None,
        source_version: str | None = None,
        change_note: str = "",
        actor: str = "system",
    ) -> KnowledgeRecord:
        kid = _validate_identifier(knowledge_id, "knowledge_id")
        clean_actor = _validate_non_empty(actor, "actor")
        clean_note = redact_text(change_note or "")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._require_isolated_row(conn, kid, ws_key)
                if row is None:
                    raise KnowledgeStoreError(f"Bilgi kaydı bulunamadı: {kid}")
                current = self._row_to_record(row)
                if current.verification_status == KnowledgeVerificationStatus.ARCHIVED:
                    raise KnowledgeStoreError(f"Arşivlenmiş bilgi kaydı değiştirilemez: {kid}")

                new_title = _validate_non_empty(title, "title") if title is not None else current.title
                new_content = _validate_non_empty(content, "content") if content is not None else current.content
                new_cat = _validate_non_empty(category, "category") if category is not None else current.category
                new_tags = (
                    tuple(sorted({redact_text(str(t).strip()) for t in tags if str(t).strip()}))
                    if tags is not None
                    else current.tags
                )
                new_src_ver = (
                    _validate_non_empty(source_version, "source_version")
                    if source_version is not None
                    else current.source_version
                )
                new_hash = _compute_content_hash(new_title, new_content, new_cat)
                new_ver = current.version + 1

                conn.execute(
                    """
                    UPDATE knowledge_items
                    SET title = ?, content = ?, category = ?, tags_json = ?,
                        source_version = ?, content_hash = ?, version = ?, updated_at = ?
                    WHERE knowledge_id = ? AND workspace_key = ?
                    """,
                    (
                        new_title,
                        new_content,
                        new_cat,
                        json.dumps(list(new_tags), ensure_ascii=False),
                        new_src_ver,
                        new_hash,
                        new_ver,
                        now,
                        kid,
                        ws_key,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO knowledge_versions (
                        knowledge_id, workspace_key, version, title, content,
                        content_hash, source_version, change_note, actor, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (kid, ws_key, new_ver, new_title, new_content, new_hash, new_src_ver, clean_note, clean_actor, now),
                )
                self._sync_fts(
                    conn,
                    knowledge_id=kid,
                    workspace_key=ws_key,
                    title=new_title,
                    content=new_content,
                    category=new_cat,
                    tags=new_tags,
                )
                updated = conn.execute(
                    "SELECT * FROM knowledge_items WHERE knowledge_id = ?", (kid,)
                ).fetchone()
                conn.execute("COMMIT")
                return self._row_to_record(updated)
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise DuplicateKnowledgeError(f"Güncelleme yinelenen içerik oluşturuyor: {kid}") from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_version_history(
        self, knowledge_id: str, workspace_path: str | Path
    ) -> list[KnowledgeVersionRecord]:
        kid = _validate_identifier(knowledge_id, "knowledge_id")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            if self._require_isolated_row(conn, kid, ws_key) is None:
                raise KnowledgeStoreError(f"Bilgi kaydı bulunamadı: {kid}")
            rows = conn.execute(
                """
                SELECT * FROM knowledge_versions
                WHERE knowledge_id = ? AND workspace_key = ?
                ORDER BY version ASC
                """,
                (kid, ws_key),
            ).fetchall()
        return [self._row_to_version(r) for r in rows]

    def _set_status(
        self,
        knowledge_id: str,
        workspace_path: str | Path,
        *,
        status: KnowledgeVerificationStatus,
        actor: str,
        note: str = "",
    ) -> KnowledgeRecord:
        kid = _validate_identifier(knowledge_id, "knowledge_id")
        _validate_non_empty(actor, "actor")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        now = utc_now_iso()
        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._require_isolated_row(conn, kid, ws_key)
                if row is None:
                    raise KnowledgeStoreError(f"Bilgi kaydı bulunamadı: {kid}")
                verified_at = now if status == KnowledgeVerificationStatus.VERIFIED else row["verified_at"]
                conn.execute(
                    """
                    UPDATE knowledge_items
                    SET verification_status = ?, updated_at = ?, verified_at = ?
                    WHERE knowledge_id = ? AND workspace_key = ?
                    """,
                    (status.value, now, verified_at, kid, ws_key),
                )
                updated = conn.execute(
                    "SELECT * FROM knowledge_items WHERE knowledge_id = ?", (kid,)
                ).fetchone()
                conn.execute("COMMIT")
                return self._row_to_record(updated)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def verify_knowledge(
        self, knowledge_id: str, workspace_path: str | Path, *, actor: str
    ) -> KnowledgeRecord:
        return self._set_status(
            knowledge_id, workspace_path, status=KnowledgeVerificationStatus.VERIFIED, actor=actor
        )

    def deprecate_knowledge(
        self, knowledge_id: str, workspace_path: str | Path, *, actor: str, reason: str = ""
    ) -> KnowledgeRecord:
        return self._set_status(
            knowledge_id,
            workspace_path,
            status=KnowledgeVerificationStatus.DEPRECATED,
            actor=actor,
            note=reason,
        )

    def archive_knowledge(
        self, knowledge_id: str, workspace_path: str | Path, *, actor: str
    ) -> KnowledgeRecord:
        return self._set_status(
            knowledge_id, workspace_path, status=KnowledgeVerificationStatus.ARCHIVED, actor=actor
        )

    def detect_source_change(
        self,
        knowledge_id: str,
        workspace_path: str | Path,
        *,
        new_source_version: str | None = None,
        new_content: str | None = None,
    ) -> dict[str, Any]:
        rec = self.get_knowledge(knowledge_id, workspace_path)
        if rec is None:
            raise KnowledgeStoreError(f"Bilgi kaydı bulunamadı: {knowledge_id}")
        version_changed = (
            new_source_version is not None and new_source_version.strip() != rec.source_version
        )
        content_changed = False
        if new_content is not None:
            candidate_hash = _compute_content_hash(rec.title, redact_text(new_content.strip()), rec.category)
            content_changed = candidate_hash != rec.content_hash
        return {
            "knowledge_id": rec.knowledge_id,
            "version_changed": version_changed,
            "content_changed": content_changed,
            "current_source_version": rec.source_version,
        }

    def promote_from_episodic(
        self,
        knowledge_id: str,
        workspace_path: str | Path,
        *,
        episodic_record: EpisodicExperienceRecord,
        actor: str,
        category: str = "experience_derived",
    ) -> KnowledgeRecord:
        """Doğrulanmış Episodic Memory kaydını kontrollü olarak Knowledge'a aktarır (pending olarak)."""
        ws_key = workspace_key_for(normalize_path(workspace_path))
        if episodic_record.workspace_key != ws_key:
            raise KnowledgeIsolationError(
                f"Farklı workspace'e ait deneyim ({episodic_record.experience_id}) aktarılamaz."
            )
        if not episodic_record.is_trusted:
            raise KnowledgeStoreError(
                f"Doğrulanmamış deneyim ({episodic_record.experience_id}) Knowledge katmanına aktarılamaz."
            )
        return self.create_knowledge(
            knowledge_id,
            workspace_path,
            project_id=episodic_record.project_id,
            title=f"Ders: {episodic_record.task_type} ({episodic_record.error_category})",
            content=f"Kök neden: {episodic_record.root_cause}\nDers: {episodic_record.lesson}",
            category=category,
            tags=(episodic_record.task_type, episodic_record.outcome.value),
            source_type="episodic_experience",
            source_reference=episodic_record.experience_id,
            source_version=episodic_record.updated_at,
            metadata={"source_task_id": episodic_record.source_task_id},
            actor=actor,
        )

    def search_knowledge(
        self,
        workspace_path: str | Path,
        *,
        query: str = "",
        category: str | None = None,
        tag: str | None = None,
        project_id: str | None = None,
        source_reference: str | None = None,
        verified_only: bool = False,
        include_archived: bool = False,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        ws_key = workspace_key_for(normalize_path(workspace_path))
        clauses = ["k.workspace_key = ?"]
        params: list[Any] = [ws_key]
        if not include_archived:
            clauses.append("k.verification_status != 'archived'")
        if verified_only:
            clauses.append("k.verification_status = 'verified'")
        if category is not None:
            clauses.append("k.category = ?")
            params.append(category.strip())
        if project_id is not None:
            clauses.append("k.project_id = ?")
            params.append(_validate_identifier(project_id, "project_id"))
        if source_reference is not None:
            clauses.append("k.source_reference = ?")
            params.append(source_reference.strip())
        if tag is not None:
            clauses.append("k.tags_json LIKE ?")
            params.append(f'%"{tag.strip()}"%')

        engine = "like_fallback"
        use_fts = self._fts5_enabled and bool(query.strip())
        fts_expr = _build_fts_query(query) if use_fts else None

        with self._db.connect() as conn:
            if use_fts and fts_expr is not None:
                engine = "fts5"
                sql = (
                    "SELECT k.* FROM knowledge_items k "
                    "JOIN knowledge_fts f ON f.knowledge_id = k.knowledge_id "
                    "WHERE f.workspace_key = ? AND knowledge_fts MATCH ? AND "
                    + " AND ".join(clauses)
                    + " ORDER BY k.updated_at DESC LIMIT ?"
                )
                rows = conn.execute(
                    sql, (ws_key, fts_expr, *params, max(1, int(limit)))
                ).fetchall()
            else:
                if query.strip():
                    pat = f"%{query.strip()}%"
                    clauses.append("(k.title LIKE ? OR k.content LIKE ? OR k.tags_json LIKE ?)")
                    params.extend([pat, pat, pat])
                sql = (
                    "SELECT k.* FROM knowledge_items k WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY k.updated_at DESC LIMIT ?"
                )
                rows = conn.execute(sql, (*params, max(1, int(limit)))).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            d = self._row_to_record(r).to_dict()
            d["search_engine"] = engine
            results.append(d)
        return results

    # ------------------------------------------------------------------
    # KnowledgeIndexProtocol implementation
    # ------------------------------------------------------------------

    def index_document(
        self, doc_id: str, title: str, content: str, source_meta: dict[str, Any]
    ) -> None:
        ws_path = source_meta.get("workspace_path")
        if not ws_path:
            raise ValueError("index_document için source_meta['workspace_path'] zorunludur.")
        self.create_knowledge(
            doc_id,
            ws_path,
            title=title,
            content=content,
            category=str(source_meta.get("category") or "general"),
            tags=source_meta.get("tags") or (),
            source_type=str(source_meta.get("source_type") or "document"),
            source_reference=str(source_meta.get("source_reference") or doc_id),
            source_version=str(source_meta.get("source_version") or "1.0"),
            project_id=source_meta.get("project_id"),
        )

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        pat = f"%{query.strip()}%"
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM knowledge_items
                WHERE verification_status != 'archived'
                  AND (title LIKE ? OR content LIKE ? OR tags_json LIKE ?)
                ORDER BY updated_at DESC LIMIT ?
                """,
                (pat, pat, pat, max(1, int(limit))),
            ).fetchall()
        return [self._row_to_record(r).to_dict() for r in rows]

    def get_citations(self, doc_id: str) -> list[dict[str, Any]]:
        kid = _validate_identifier(doc_id, "doc_id")
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM knowledge_items WHERE knowledge_id = ?", (kid,)
            ).fetchone()
        if row is None:
            return []
        rec = self._row_to_record(row)
        return [
            {
                "knowledge_id": rec.knowledge_id,
                "source_type": rec.source_type,
                "source_reference": rec.source_reference,
                "source_version": rec.source_version,
                "content_hash": rec.content_hash,
                "verification_status": rec.verification_status.value,
            }
        ]

    # ------------------------------------------------------------------
    # MemoryStoreProtocol implementation (Knowledge/Semantic layer only)
    # ------------------------------------------------------------------

    def put(self, layer: str, key: str, payload: dict[str, Any], tags: tuple[str, ...] = ()) -> None:
        if layer not in ("knowledge", "semantic"):
            raise KnowledgeStoreError(
                f"KnowledgeStore yalnızca 'knowledge'/'semantic' katmanını kabul eder; reddedilen: {layer!r}"
            )
        ws_path = payload.get("workspace_path")
        if not ws_path:
            raise ValueError("KnowledgeStore.put için payload['workspace_path'] zorunludur.")
        self.create_knowledge(
            key,
            ws_path,
            title=str(payload.get("title") or key),
            content=str(payload.get("content") or ""),
            category=str(payload.get("category") or "general"),
            tags=tags or tuple(payload.get("tags") or ()),
            source_type=str(payload.get("source_type") or "manual"),
            source_reference=str(payload.get("source_reference") or key),
            source_version=str(payload.get("source_version") or "1.0"),
            project_id=payload.get("project_id"),
            metadata=payload.get("metadata"),
        )

    def query(self, layer: str, text: str, limit: int = 10) -> list[dict[str, Any]]:
        if layer not in ("knowledge", "semantic"):
            raise KnowledgeStoreError(
                f"KnowledgeStore yalnızca 'knowledge'/'semantic' katmanını sorgular; reddedilen: {layer!r}"
            )
        return self.search(text, limit=limit)

    def get_context(self, workspace_key: str, budget: int) -> dict[str, Any]:
        with self._db.connect() as conn:
            verified_rows = conn.execute(
                """
                SELECT * FROM knowledge_items
                WHERE workspace_key = ? AND verification_status = 'verified'
                ORDER BY verified_at DESC, updated_at DESC LIMIT ?
                """,
                (workspace_key, max(1, min(int(budget), 50))),
            ).fetchall()
            unverified_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM knowledge_items
                WHERE workspace_key = ? AND verification_status != 'verified'
                """,
                (workspace_key,),
            ).fetchone()
        return {
            "workspace_key": workspace_key,
            "verified_knowledge": [self._row_to_record(r).to_dict() for r in verified_rows],
            "unverified_count": int(unverified_row["cnt"]) if unverified_row is not None else 0,
        }
