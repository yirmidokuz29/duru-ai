"""Yarım kalan görev aktarımı (`HandoffPacket`) ve çalışma alanı özetleme modülü.

Amaç:
    Bir sağlayıcı kota, bağlantı veya çalışma hatası nedeniyle görevi
    tamamlayamadığında mevcut dosyaları ve ilerlemeyi koruyarak bir sonraki
    sağlayıcıya temiz ve eksiksiz bir bağlam paketi (`HandoffPacket`) devretmek.

Çalışma Biçimi:
    Hedef çalışma alanındaki mevcut dosyaları tarayıp SHA-256 doğrulama
    özetlerini çıkarır; son checkpoint ve ortak proje hafızasıyla birleştirerek
    hem SQLite'a hem `tasks/handoffs/` dizinine kaydeder.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from duru.core.errors import ErrorCategory, WorkspaceBoundaryError
from duru.data.lock_manager import validate_workspace_subpath
from duru.core.models import CheckpointRecord, HandoffPacket, TaskEnvelope
from duru.governance.redaction import redact_text

_IGNORED_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules"})


def snapshot_workspace_files(workspace_dir: Path) -> tuple[list[str], dict[str, str]]:
    """Çalışma alanındaki mevcut dosyaların göreceli yollarını ve SHA-256 özetlerini döner."""
    if not workspace_dir.is_dir():
        return [], {}

    try:
        validate_workspace_subpath(workspace_dir, ".")
    except (OSError, WorkspaceBoundaryError):
        return [], {}

    files: list[str] = []
    checksums: dict[str, str] = {}
    for root_str, dirnames, filenames in os.walk(workspace_dir):
        root_path = Path(root_str)
        safe_dirs = []
        for name in sorted(dirnames):
            if name in _IGNORED_DIRS:
                continue
            try:
                validate_workspace_subpath(workspace_dir, root_path / name)
            except (OSError, WorkspaceBoundaryError):
                continue
            safe_dirs.append(name)
        dirnames[:] = safe_dirs
        for name in sorted(filenames):
            file_path = root_path / name
            rel = file_path.relative_to(workspace_dir).as_posix()
            try:
                target = validate_workspace_subpath(workspace_dir, file_path)
                if not target.is_file():
                    continue
                checksums[rel] = _sha256_file(target)
            except (OSError, WorkspaceBoundaryError):
                checksums[rel] = "unreadable"
            files.append(rel)
    return sorted(files), checksums


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_handoff_packet(
    *,
    envelope: TaskEnvelope,
    handoff_version: int,
    previous_provider: str,
    failure_category: ErrorCategory,
    failure_reason: str,
    completed_steps: list[str],
    remaining_steps: list[str],
    checkpoint: CheckpointRecord | None,
    workspace_dir: Path,
    project_memory_snapshot: dict[str, Any],
    last_output_summary: str,
    test_results: list[dict[str, Any]] | None = None,
) -> HandoffPacket:
    """Devir anındaki tüm ilerleme, dosya özetleri, test sonuçları ve kısıtları `HandoffPacket` olarak paketler."""
    disk_files, disk_checksums = snapshot_workspace_files(workspace_dir)
    merged_files = list(dict.fromkeys([*(checkpoint.touched_files if checkpoint else []), *disk_files]))
    merged_checksums = dict(checkpoint.file_checksums if checkpoint else {})
    merged_checksums.update(disk_checksums)

    return HandoffPacket(
        task_id=envelope.task_id,
        handoff_version=handoff_version,
        original_goal=envelope.goal,
        workspace_path=envelope.workspace_path,
        previous_provider=previous_provider,
        failure_category=failure_category,
        failure_reason=redact_text(failure_reason),
        acceptance_criteria=list(envelope.acceptance_criteria),
        completed_steps=list(dict.fromkeys(completed_steps)),
        remaining_steps=list(remaining_steps),
        touched_files=merged_files,
        file_checksums=merged_checksums,
        test_results=list(test_results or []),
        project_memory_snapshot=project_memory_snapshot,
        last_output_summary=redact_text(last_output_summary),
        constraints=[
            "Mevcut dosyaları silmeden veya bozmadan kalan adımları tamamla.",
            "Korunan dış klasörlere dokunma.",
            "Çıktılara ve dosyalara gizli anahtar/token yazma.",
        ],
    )
