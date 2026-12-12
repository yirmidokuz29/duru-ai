"""Faz 3.2.3 — Episodic Memory Foundation (`duru.data.episodic_memory`).

Amaç:
    Duru.ai'nin geçmiş görevlerden, sonuçlardan, hatalardan ve çözümlerden
    doğrulanabilir deneyim kayıtları oluşturmasını ve geri çağırmasını
    mevcut SQLite (`DatabaseHandle`) üzerinde `workspace_key` izolasyonu,
    proje ilişkisi doğrulaması, sır maskeleme (`redaction`) ve Kırmızı Kurallar
    korumasıyla güvenli biçimde sağlamak.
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
from duru.core.models import ExperienceRecord, utc_now_iso
from duru.data.task_store import DatabaseHandle
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.redaction import redact_object, redact_text

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_FORBIDDEN_RED_RULE_KEYS = frozenset(
    {
        "override_red_rules",
        "bypass_red_rules",
        "disable_red_rules",
        "bypass_governance",
        "override_ai_memory_v2",
    }
)


class EpisodicMemoryError(DuruError):
    """Episodic Memory katmanı genel hatası."""


class EpisodicMemoryIsolationError(EpisodicMemoryError):
    """Başka bir workspace'e ait Episodic Memory veya Proje kaydına yetkisiz erişim hatası."""


class DuplicateExperienceError(EpisodicMemoryError):
    """Aynı workspace içinde yinelenen deneyim kaydı girişimi hatası."""


class ExperienceOutcome(StrEnum):
    """Görev deneyimi sonuç türü."""

    SUCCESS = "success"
    FAILURE = "failure"


class ExperienceVerificationStatus(StrEnum):
    """Deneyim doğrulama yaşam döngüsü durumları."""

    PENDING = "pending"
    VERIFIED = "verified"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"


def _validate_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value.strip()):
        raise ValueError(f"Geçersiz {field_name}: {value!r}")
    return value.strip()


def _validate_non_empty_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} boş olamaz.")
    return redact_text(value.strip())


def _enforce_red_rules_boundary(metadata: dict[str, Any]) -> None:
    """Kırmızı Kuralların deneyimlerle geçersiz kılınmasını engeller."""
    for key, val in metadata.items():
        if str(key).strip().lower() in _FORBIDDEN_RED_RULE_KEYS and bool(val):
            raise EpisodicMemoryError(
                f"Kırmızı Kurallar deneyim kayıtlarıyla geçersiz kılınamaz: {key!r}"
            )


def _compute_dedupe_hash(
    *,
    task_type: str,
    outcome: str,
    error_category: str,
    root_cause: str,
    solution: str,
    lesson: str,
) -> str:
    canonical = json.dumps(
        {
            "task_type": task_type.strip().lower(),
            "outcome": outcome.strip().lower(),
            "error_category": error_category.strip().upper(),
            "root_cause": root_cause.strip().lower(),
            "solution": solution.strip().lower(),
            "lesson": lesson.strip().lower(),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EpisodicExperienceRecord:
    """Tek bir görev deneyiminin kalıcı Episodic Memory kaydı."""

    experience_id: str
    workspace_key: str
    workspace_path: str
    project_id: str | None
    source_task_id: str
    task_type: str
    outcome: ExperienceOutcome
    error_category: str
    root_cause: str
    method_used: str
    solution: str
    result_summary: str
    lesson: str
    verification_status: ExperienceVerificationStatus
    superseded_by: str | None
    dedupe_hash: str
    metadata: dict[str, Any]
    created_at: str
    updated_at: str
    verified_at: str | None = None

    @property
    def is_trusted(self) -> bool:
        """Yalnızca 'verified' durumundaki deneyimler güvenilir bilgi sayılır."""
        return self.verification_status == ExperienceVerificationStatus.VERIFIED

    def to_core_record(self) -> ExperienceRecord:
        """Çekirdek `ExperienceRecord` sözleşmesine dönüştürür."""
        return ExperienceRecord(
            experience_id=self.experience_id,
            task_id=self.source_task_id,
            error_category=self.error_category,
            root_cause=self.root_cause,
            lesson=self.lesson,
            verified_by_human=self.is_trusted,
            created_at=self.created_at,
        )

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "experience_id": self.experience_id,
                    "workspace_key": self.workspace_key,
                    "workspace_path": self.workspace_path,
                    "project_id": self.project_id,
                    "source_task_id": self.source_task_id,
                    "task_type": self.task_type,
                    "outcome": self.outcome.value,
                    "error_category": self.error_category,
                    "root_cause": self.root_cause,
                    "method_used": self.method_used,
                    "solution": self.solution,
                    "result_summary": self.result_summary,
                    "lesson": self.lesson,
                    "verification_status": self.verification_status.value,
                    "is_trusted": self.is_trusted,
                    "superseded_by": self.superseded_by,
                    "dedupe_hash": self.dedupe_hash,
                    "metadata": dict(self.metadata),
                    "created_at": self.created_at,
                    "updated_at": self.updated_at,
                    "verified_at": self.verified_at,
                }
            )
        )


@dataclass(frozen=True)
class VerificationHistoryRecord:
    """Bir deneyimin doğrulama durum geçiş geçmişi kaydı."""

    history_id: int
    experience_id: str
    workspace_key: str
    from_status: ExperienceVerificationStatus
    to_status: ExperienceVerificationStatus
    actor: str
    note: str
    superseded_by: str | None
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return dict(
            redact_object(
                {
                    "history_id": self.history_id,
                    "experience_id": self.experience_id,
                    "workspace_key": self.workspace_key,
                    "from_status": self.from_status.value,
                    "to_status": self.to_status.value,
                    "actor": self.actor,
                    "note": self.note,
                    "superseded_by": self.superseded_by,
                    "created_at": self.created_at,
                }
            )
        )


class EpisodicMemoryStore:
    """SQLite destekli, `workspace_key` izole Episodic Memory deposu.

    `MemoryStoreProtocol` ve `ExperienceStoreProtocol` sözleşmelerini birlikte uygular.
    Otomatik öz-değişiklik yapmaz; yalnızca deneyim saklar, doğrular ve geri çağırır.
    """

    def __init__(self, db: DatabaseHandle) -> None:
        self._db = db

    @staticmethod
    def _row_to_record(row: Any) -> EpisodicExperienceRecord:
        try:
            meta = json.loads(row["metadata_json"])
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
        return EpisodicExperienceRecord(
            experience_id=str(row["experience_id"]),
            workspace_key=str(row["workspace_key"]),
            workspace_path=str(row["workspace_path"]),
            project_id=row["project_id"],
            source_task_id=str(row["source_task_id"]),
            task_type=str(row["task_type"]),
            outcome=ExperienceOutcome(str(row["outcome"])),
            error_category=str(row["error_category"]),
            root_cause=str(row["root_cause"]),
            method_used=str(row["method_used"]),
            solution=str(row["solution"]),
            result_summary=str(row["result_summary"]),
            lesson=str(row["lesson"]),
            verification_status=ExperienceVerificationStatus(str(row["verification_status"])),
            superseded_by=row["superseded_by"],
            dedupe_hash=str(row["dedupe_hash"]),
            metadata=meta,
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            verified_at=row["verified_at"],
        )

    @staticmethod
    def _row_to_history(row: Any) -> VerificationHistoryRecord:
        return VerificationHistoryRecord(
            history_id=int(row["id"]),
            experience_id=str(row["experience_id"]),
            workspace_key=str(row["workspace_key"]),
            from_status=ExperienceVerificationStatus(str(row["from_status"])),
            to_status=ExperienceVerificationStatus(str(row["to_status"])),
            actor=str(row["actor"]),
            note=str(row["note"]),
            superseded_by=row["superseded_by"],
            created_at=str(row["created_at"]),
        )

    def _require_isolated_experience(self, conn: Any, experience_id: str, workspace_key: str) -> Any:
        row = conn.execute(
            "SELECT * FROM episodic_experiences WHERE experience_id = ?", (experience_id,)
        ).fetchone()
        if row is None:
            return None
        if str(row["workspace_key"]) != workspace_key:
            raise EpisodicMemoryIsolationError(
                f"Yetkisiz erişim: experience_id={experience_id!r} bu workspace'e ait değil."
            )
        return row

    def _validate_project_relation(self, conn: Any, project_id: str, workspace_key: str) -> None:
        row = conn.execute(
            "SELECT project_id, workspace_key FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if row is None:
            raise EpisodicMemoryError(f"İlişkilendirilecek proje bulunamadı: {project_id}")
        if str(row["workspace_key"]) != workspace_key:
            raise EpisodicMemoryIsolationError(
                f"Yetkisiz proje ilişkisi: project_id={project_id!r} bu workspace'e ait değil."
            )

    def create_experience(
        self,
        experience_id: str,
        workspace_path: str | Path,
        *,
        source_task_id: str,
        outcome: ExperienceOutcome | str,
        root_cause: str,
        lesson: str,
        project_id: str | None = None,
        task_type: str = "general",
        error_category: str = "NONE",
        method_used: str = "",
        solution: str = "",
        result_summary: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> EpisodicExperienceRecord:
        eid = _validate_identifier(experience_id, "experience_id")
        tid = _validate_identifier(source_task_id, "source_task_id")
        pid = _validate_identifier(project_id, "project_id") if project_id is not None else None
        out = outcome if isinstance(outcome, ExperienceOutcome) else ExperienceOutcome(str(outcome))
        clean_task_type = _validate_non_empty_text(task_type, "task_type")
        clean_err = _validate_non_empty_text(error_category or "NONE", "error_category")
        clean_root = _validate_non_empty_text(root_cause, "root_cause")
        clean_lesson = _validate_non_empty_text(lesson, "lesson")
        clean_method = redact_text(method_used or "")
        clean_solution = redact_text(solution or "")
        clean_result = redact_text(result_summary or "")

        raw_meta = dict(metadata or {})
        _enforce_red_rules_boundary(raw_meta)
        clean_meta = redact_object(raw_meta)

        norm = normalize_path(workspace_path)
        ws_key = workspace_key_for(norm)
        dedupe_hash = _compute_dedupe_hash(
            task_type=clean_task_type,
            outcome=out.value,
            error_category=clean_err,
            root_cause=clean_root,
            solution=clean_solution,
            lesson=clean_lesson,
        )
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._require_isolated_experience(conn, eid, ws_key)
                if existing is not None:
                    raise DuplicateExperienceError(f"Deneyim kimliği zaten mevcut: {eid}")
                if pid is not None:
                    self._validate_project_relation(conn, pid, ws_key)
                conn.execute(
                    """
                    INSERT INTO episodic_experiences (
                        experience_id, workspace_key, workspace_path, project_id,
                        source_task_id, task_type, outcome, error_category,
                        root_cause, method_used, solution, result_summary, lesson,
                        verification_status, superseded_by, dedupe_hash,
                        metadata_json, created_at, updated_at, verified_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, NULL)
                    """,
                    (
                        eid,
                        ws_key,
                        norm,
                        pid,
                        tid,
                        clean_task_type,
                        out.value,
                        clean_err,
                        clean_root,
                        clean_method,
                        clean_solution,
                        clean_result,
                        clean_lesson,
                        ExperienceVerificationStatus.PENDING.value,
                        dedupe_hash,
                        json.dumps(clean_meta, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM episodic_experiences WHERE experience_id = ?", (eid,)
                ).fetchone()
                conn.execute("COMMIT")
                return self._row_to_record(row)
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise DuplicateExperienceError(
                    f"Yinelenen deneyim kaydı tespit edildi (workspace_key={ws_key})."
                ) from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get_experience(
        self, experience_id: str, workspace_path: str | Path
    ) -> EpisodicExperienceRecord | None:
        eid = _validate_identifier(experience_id, "experience_id")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            row = self._require_isolated_experience(conn, eid, ws_key)
            return self._row_to_record(row) if row is not None else None

    def list_experiences(
        self,
        workspace_path: str | Path,
        *,
        project_id: str | None = None,
        outcome: ExperienceOutcome | None = None,
        verification_status: ExperienceVerificationStatus | None = None,
        limit: int = 50,
    ) -> list[EpisodicExperienceRecord]:
        ws_key = workspace_key_for(normalize_path(workspace_path))
        clauses = ["workspace_key = ?"]
        params: list[Any] = [ws_key]
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(_validate_identifier(project_id, "project_id"))
        if outcome is not None:
            clauses.append("outcome = ?")
            params.append(outcome.value)
        if verification_status is not None:
            clauses.append("verification_status = ?")
            params.append(verification_status.value)
        params.append(max(1, int(limit)))
        sql = (
            "SELECT * FROM episodic_experiences WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at DESC, experience_id ASC LIMIT ?"
        )
        with self._db.connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_record(r) for r in rows]

    def search_experiences(
        self,
        workspace_path: str | Path,
        *,
        text: str = "",
        task_type: str | None = None,
        error_category: str | None = None,
        project_id: str | None = None,
        verified_only: bool = False,
        limit: int = 20,
    ) -> list[EpisodicExperienceRecord]:
        ws_key = workspace_key_for(normalize_path(workspace_path))
        clauses = ["workspace_key = ?"]
        params: list[Any] = [ws_key]
        if verified_only:
            clauses.append("verification_status = ?")
            params.append(ExperienceVerificationStatus.VERIFIED.value)
        if task_type is not None:
            clauses.append("task_type = ?")
            params.append(task_type.strip())
        if error_category is not None:
            clauses.append("error_category = ?")
            params.append(error_category.strip())
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(_validate_identifier(project_id, "project_id"))
        if text.strip():
            pat = f"%{text.strip()}%"
            clauses.append(
                "(root_cause LIKE ? OR solution LIKE ? OR lesson LIKE ? OR method_used LIKE ? OR result_summary LIKE ?)"
            )
            params.extend([pat, pat, pat, pat, pat])
        params.append(max(1, int(limit)))
        sql = (
            "SELECT * FROM episodic_experiences WHERE "
            + " AND ".join(clauses)
            + " ORDER BY updated_at DESC LIMIT ?"
        )
        with self._db.connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_record(r) for r in rows]

    def _transition_verification(
        self,
        experience_id: str,
        workspace_path: str | Path,
        *,
        target_status: ExperienceVerificationStatus,
        actor: str,
        note: str = "",
        superseded_by: str | None = None,
    ) -> EpisodicExperienceRecord:
        eid = _validate_identifier(experience_id, "experience_id")
        clean_actor = _validate_non_empty_text(actor, "actor")
        clean_note = redact_text(note or "")
        sup_id = _validate_identifier(superseded_by, "superseded_by") if superseded_by is not None else None
        if sup_id == eid:
            raise ValueError("Bir deneyim kendisi tarafından supersede edilemez.")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        now = utc_now_iso()

        with self._db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._require_isolated_experience(conn, eid, ws_key)
                if row is None:
                    raise EpisodicMemoryError(f"Deneyim bulunamadı: {eid}")
                current_status = ExperienceVerificationStatus(str(row["verification_status"]))
                if current_status in (
                    ExperienceVerificationStatus.REJECTED,
                    ExperienceVerificationStatus.SUPERSEDED,
                ):
                    raise EpisodicMemoryError(
                        f"Terminal durumdaki deneyim ({current_status.value}) değiştirilemez: {eid}"
                    )
                if target_status == ExperienceVerificationStatus.SUPERSEDED:
                    if sup_id is None:
                        raise ValueError("superseded durumu için superseded_by zorunludur.")
                    rep = self._require_isolated_experience(conn, sup_id, ws_key)
                    if rep is None:
                        raise EpisodicMemoryError(f"Yerine geçecek deneyim bulunamadı: {sup_id}")

                verified_at = now if target_status == ExperienceVerificationStatus.VERIFIED else row["verified_at"]
                conn.execute(
                    """
                    UPDATE episodic_experiences
                    SET verification_status = ?, superseded_by = ?, updated_at = ?, verified_at = ?
                    WHERE experience_id = ? AND workspace_key = ?
                    """,
                    (target_status.value, sup_id, now, verified_at, eid, ws_key),
                )
                conn.execute(
                    """
                    INSERT INTO experience_verification_history (
                        experience_id, workspace_key, from_status, to_status,
                        actor, note, superseded_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (eid, ws_key, current_status.value, target_status.value, clean_actor, clean_note, sup_id, now),
                )
                updated = conn.execute(
                    "SELECT * FROM episodic_experiences WHERE experience_id = ?", (eid,)
                ).fetchone()
                conn.execute("COMMIT")
                return self._row_to_record(updated)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def verify_experience(
        self, experience_id: str, workspace_path: str | Path, *, actor: str, note: str = ""
    ) -> EpisodicExperienceRecord:
        return self._transition_verification(
            experience_id,
            workspace_path,
            target_status=ExperienceVerificationStatus.VERIFIED,
            actor=actor,
            note=note,
        )

    def reject_experience(
        self, experience_id: str, workspace_path: str | Path, *, actor: str, note: str = ""
    ) -> EpisodicExperienceRecord:
        return self._transition_verification(
            experience_id,
            workspace_path,
            target_status=ExperienceVerificationStatus.REJECTED,
            actor=actor,
            note=note,
        )

    def supersede_experience(
        self,
        experience_id: str,
        workspace_path: str | Path,
        *,
        superseded_by: str,
        actor: str,
        note: str = "",
    ) -> EpisodicExperienceRecord:
        return self._transition_verification(
            experience_id,
            workspace_path,
            target_status=ExperienceVerificationStatus.SUPERSEDED,
            actor=actor,
            note=note,
            superseded_by=superseded_by,
        )

    def get_verification_history(
        self, experience_id: str, workspace_path: str | Path
    ) -> list[VerificationHistoryRecord]:
        eid = _validate_identifier(experience_id, "experience_id")
        ws_key = workspace_key_for(normalize_path(workspace_path))
        with self._db.connect() as conn:
            row = self._require_isolated_experience(conn, eid, ws_key)
            if row is None:
                raise EpisodicMemoryError(f"Deneyim bulunamadı: {eid}")
            rows = conn.execute(
                """
                SELECT * FROM experience_verification_history
                WHERE experience_id = ? AND workspace_key = ?
                ORDER BY id ASC
                """,
                (eid, ws_key),
            ).fetchall()
        return [self._row_to_history(r) for r in rows]

    # ------------------------------------------------------------------
    # ExperienceStoreProtocol implementation
    # ------------------------------------------------------------------

    def record_experience(
        self,
        record: ExperienceRecord,
        *,
        workspace_path: str | Path | None = None,
        task_type: str = "general",
        outcome: ExperienceOutcome = ExperienceOutcome.FAILURE,
        project_id: str | None = None,
    ) -> None:
        ws_path = workspace_path if workspace_path is not None else Path.cwd()
        self.create_experience(
            record.experience_id,
            ws_path,
            source_task_id=record.task_id,
            project_id=project_id,
            task_type=task_type,
            outcome=outcome,
            error_category=record.error_category,
            root_cause=record.root_cause,
            lesson=record.lesson,
        )

    def find_similar(
        self, task_type: str, error_category: str | None = None, limit: int = 5
    ) -> list[ExperienceRecord]:
        clauses = ["task_type = ?"]
        params: list[Any] = [task_type.strip()]
        if error_category is not None:
            clauses.append("error_category = ?")
            params.append(error_category.strip())
        params.append(max(1, int(limit)))
        sql = (
            "SELECT * FROM episodic_experiences WHERE "
            + " AND ".join(clauses)
            + " ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, updated_at DESC LIMIT ?"
        )
        with self._db.connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_record(r).to_core_record() for r in rows]

    # ------------------------------------------------------------------
    # MemoryStoreProtocol implementation (Episodic layer only; AI-Memory V2 read-only)
    # ------------------------------------------------------------------

    def put(self, layer: str, key: str, payload: dict[str, Any], tags: tuple[str, ...] = ()) -> None:
        if layer != "episodic":
            raise EpisodicMemoryError(
                f"EpisodicMemoryStore yalnızca 'episodic' katmanını kabul eder; reddedilen: {layer!r}"
            )
        ws_path = payload.get("workspace_path")
        if not ws_path:
            raise ValueError("EpisodicMemoryStore.put için payload['workspace_path'] zorunludur.")
        meta = dict(payload.get("metadata", {}))
        if tags:
            meta["tags"] = list(tags)
        self.create_experience(
            key,
            ws_path,
            source_task_id=str(payload.get("source_task_id") or key),
            project_id=payload.get("project_id"),
            task_type=str(payload.get("task_type") or "general"),
            outcome=payload.get("outcome") or ExperienceOutcome.SUCCESS,
            error_category=str(payload.get("error_category") or "NONE"),
            root_cause=str(payload.get("root_cause") or ""),
            method_used=str(payload.get("method_used") or ""),
            solution=str(payload.get("solution") or ""),
            result_summary=str(payload.get("result_summary") or ""),
            lesson=str(payload.get("lesson") or ""),
            metadata=meta,
        )

    def query(self, layer: str, text: str, limit: int = 10) -> list[dict[str, Any]]:
        if layer != "episodic":
            raise EpisodicMemoryError(
                f"EpisodicMemoryStore yalnızca 'episodic' katmanını sorgular; reddedilen: {layer!r}"
            )
        pattern = f"%{text}%"
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM episodic_experiences
                WHERE root_cause LIKE ? OR solution LIKE ? OR lesson LIKE ? OR method_used LIKE ?
                ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, updated_at DESC
                LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, max(1, int(limit))),
            ).fetchall()
        return [self._row_to_record(r).to_dict() for r in rows]

    def get_context(self, workspace_key: str, budget: int) -> dict[str, Any]:
        with self._db.connect() as conn:
            verified_rows = conn.execute(
                """
                SELECT * FROM episodic_experiences
                WHERE workspace_key = ? AND verification_status = 'verified'
                ORDER BY verified_at DESC, updated_at DESC LIMIT ?
                """,
                (workspace_key, max(1, min(int(budget), 50))),
            ).fetchall()
            unverified_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM episodic_experiences
                WHERE workspace_key = ? AND verification_status != 'verified'
                """,
                (workspace_key,),
            ).fetchone()
        return {
            "workspace_key": workspace_key,
            "verified_experiences": [self._row_to_record(r).to_dict() for r in verified_rows],
            "unverified_count": int(unverified_row["cnt"]) if unverified_row is not None else 0,
        }
