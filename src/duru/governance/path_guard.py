"""Path normalization and workspace boundary / symlink-junction protection.

Layer 1 (`governance`): imports ONLY `duru.core.*` and Python stdlib.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tomllib
from pathlib import Path

from duru.core.errors import WorkspaceBoundaryError

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def _is_reparse_or_link(path: Path) -> bool:
    """Yolun symlink, Windows NTFS junction veya reparse point olup olmadığını denetler."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True
    return False


def normalize_path(raw_path: str | Path) -> str:
    """Yolu gerçek mutlak yola çevirir ve Windows üzerinde harf duyarlılığını normalize eder."""
    resolved = os.path.realpath(str(raw_path))
    if os.name == "nt":
        return os.path.normcase(resolved)
    return resolved


def paths_overlap(path_a: str, path_b: str) -> bool:
    """İki dizinin aynı olup olmadığını veya birinin diğerinin alt klasörü olup olmadığını kontrol eder."""
    a = Path(path_a)
    b = Path(path_b)
    return a == b or a in b.parents or b in a.parents


def workspace_key_for(normalized_path: str) -> str:
    """Normalize edilmiş çalışma alanı yolu için deterministik SHA-256 anahtarı üretir."""
    return hashlib.sha256(normalized_path.encode("utf-8")).hexdigest()


def _split_env_paths(raw: str) -> list[Path]:
    paths: list[Path] = []
    for chunk in raw.split(os.pathsep):
        cleaned = chunk.strip()
        if cleaned:
            paths.append(Path(cleaned))
    return paths


def _load_local_protected_paths() -> list[Path]:
    """Yerel untracked `config/system.local.toml` varsa içindeki korunan yolları okur."""
    candidates: list[Path] = []
    env_root = os.environ.get("DURU_PROJECT_ROOT", "").strip()
    if env_root:
        candidates.append(Path(env_root) / "config" / "system.local.toml")
    # Paket kökünden (`src/duru/governance/path_guard.py` -> repo kökü) kontrol
    repo_root = Path(__file__).resolve().parents[3]
    candidates.append(repo_root / "config" / "system.local.toml")

    results: list[Path] = []
    seen_files: set[str] = set()
    for cfg_file in candidates:
        key = normalize_path(cfg_file)
        if key in seen_files or not cfg_file.is_file():
            continue
        seen_files.add(key)
        try:
            data = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        paths_sec = data.get("paths") or {}
        sec_sec = data.get("security") or {}
        ai_root = str(paths_sec.get("ai_memory_root", "")).strip()
        if ai_root:
            results.append(Path(ai_root))
        for raw_list in (
            paths_sec.get("ai_memory_sources") or (),
            paths_sec.get("protected_paths") or (),
            sec_sec.get("protected_paths") or (),
        ):
            for item in raw_list:
                cleaned = str(item).strip()
                if cleaned:
                    results.append(Path(cleaned))
    return results


def default_critical_protected_paths() -> tuple[Path, ...]:
    """Boş yapılandırmada dahi her zaman korunması gereken kritik sistem, anahtar ve bellek yolları.

    Makineye özel üretim, AI-Memory ve yedek yolları taşınabilir olarak
    ortam değişkenleri (`DURU_PROTECTED_PATHS`, `DURU_AI_MEMORY_ROOT`,
    `DURU_AI_MEMORY_SOURCES`, `DURU_PRODUCTION_ROOT`, `DURU_BACKUP_ROOT`) veya
    yerel `config/system.local.toml` üzerinden eklenir.
    """
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        dpapi_root = (
            Path(local_app) / "DuruAI"
            if local_app
            else Path.home() / "AppData" / "Local" / "DuruAI"
        )
    else:
        xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
        dpapi_root = (
            Path(xdg_data) / "duru-ai"
            if xdg_data
            else Path.home() / ".local" / "share" / "duru-ai"
        )

    candidates: list[Path] = [dpapi_root]
    for single_var in ("DURU_AI_MEMORY_ROOT", "DURU_PRODUCTION_ROOT", "DURU_BACKUP_ROOT"):
        val = os.environ.get(single_var, "").strip()
        if val:
            candidates.append(Path(val))
    for multi_var in ("DURU_AI_MEMORY_SOURCES", "DURU_PROTECTED_PATHS"):
        val = os.environ.get(multi_var, "").strip()
        if val:
            candidates.extend(_split_env_paths(val))
    candidates.extend(_load_local_protected_paths())

    seen: set[str] = set()
    unique: list[Path] = []
    for p in candidates:
        norm = normalize_path(p)
        if norm not in seen:
            seen.add(norm)
            unique.append(p)
    return tuple(unique)


def merge_protected_paths(
    configured_paths: tuple[str | Path, ...] | list[str | Path] | None = None,
    *,
    include_defaults: bool = True,
    extra_paths: tuple[str | Path, ...] = (),
) -> tuple[Path, ...]:
    """Yapılandırılmış korumalı yolları kritik varsayılan yollarla tekrarsız birleştirir."""
    raw: list[Path] = []
    if configured_paths:
        for item in configured_paths:
            if item is not None and str(item).strip():
                raw.append(Path(item))
    for item in extra_paths:
        if item is not None and str(item).strip():
            raw.append(Path(item))
    if include_defaults:
        raw.extend(default_critical_protected_paths())
    seen: set[str] = set()
    merged: list[Path] = []
    for p in raw:
        norm = normalize_path(p)
        if norm not in seen:
            seen.add(norm)
            merged.append(p)
    return tuple(merged)


def validate_workspace_subpath(workspace_dir: Path, target_path: str | Path) -> Path:
    """Hedef yolun çalışma alanı içinde kaldığını; junction/symlink/reparse point içermediğini doğrular."""
    if _is_reparse_or_link(workspace_dir):
        raise WorkspaceBoundaryError(
            f"Çalışma alanı kökü symlink/junction/reparse point olamaz: {workspace_dir}"
        )

    ws_real = Path(os.path.realpath(workspace_dir))
    raw = Path(target_path)
    candidate = raw if raw.is_absolute() else (workspace_dir / raw)

    probe = candidate
    for part_path in (probe, *probe.parents):
        if _is_reparse_or_link(part_path):
            raise WorkspaceBoundaryError(
                f"Symlink, junction veya reparse point üzerinden erişim engellendi: {part_path}"
            )
        if normalize_path(part_path) == normalize_path(workspace_dir):
            break

    resolved = Path(os.path.realpath(candidate))
    resolved_norm = normalize_path(resolved)
    ws_norm = normalize_path(ws_real)
    ws_p = Path(ws_norm)
    res_p = Path(resolved_norm)
    if res_p != ws_p and ws_p not in res_p.parents:
        raise WorkspaceBoundaryError(
            f"Çalışma alanı dışına çıkış engellendi: {target_path}"
        )
    return resolved
