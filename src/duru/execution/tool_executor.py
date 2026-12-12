"""NVIDIA NIM için sınırlı ve güvenli çalışma alanı araç yürütücüsü.

Amaç:
    NVIDIA NIM API tek başına dosya düzenleyen bir kodlama ajanı olmadığından,
    yalnızca hedef çalışma alanı içinde kalan kısıtlı dosya okuma/yazma/listeleme
    araçları sunmak; çalışma alanı dışına erişimi ve denetimsiz terminal
    komutlarını kesinlikle engellemek.

Çalışma Biçimi:
    Her dosya ve dizin çağrısında `core.locking.validate_workspace_subpath`
    kullanarak `..` geçişlerini, symlinkleri, Windows NTFS junctionlarını ve
    reparse pointleri reddeder. Terminal/shell çalıştırma aracı içermez.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from duru.core.errors import ProtectedPathError, WorkspaceBoundaryError
from duru.data.lock_manager import validate_workspace_subpath
from duru.governance.path_guard import merge_protected_paths, normalize_path
from duru.governance.redaction import redact_text

NVIDIA_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "Calisma alani icindeki dosya ve alt klasorleri listeler.",
            "parameters": {
                "type": "object",
                "properties": {
                    "subdir": {
                        "type": "string",
                        "description": "Calisma alanina goreli alt klasor (varsayilan '.')",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Calisma alani icindeki bir metin dosyasinin icerigini okur.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Calisma alanina goreli dosya yolu",
                    }
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Calisma alani icindeki bir dosyaya icerik yazar.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Calisma alanina goreli hedef dosya yolu",
                    },
                    "content": {
                        "type": "string",
                        "description": "Yazilacak metin icerigi",
                    },
                },
                "required": ["path", "content"],
            },
        },
    },
]


class ControlledWorkspaceToolExecutor:
    """NVIDIA NIM tool_call çıktıları için yalnızca çalışma alanı içi dosya yürütücüsü."""

    def __init__(
        self,
        workspace_dir: Path,
        *,
        max_file_bytes: int = 262_144,
        protected_paths: tuple[Path | str, ...] | None = None,
        include_default_protected_paths: bool = True,
        require_protected_paths: bool = False,
    ) -> None:
        self._workspace_dir = workspace_dir
        self._max_file_bytes = max_file_bytes
        if protected_paths is not None and not isinstance(protected_paths, (tuple, list)):
            raise ProtectedPathError("protected_paths geçerli bir yol koleksiyonu olmalıdır (fail-closed).")
        merged = merge_protected_paths(
            protected_paths,
            include_defaults=include_default_protected_paths,
        )
        if require_protected_paths and not merged:
            raise ProtectedPathError("Boş protected_paths yapılandırmasıyla yürütücü başlatılamaz (fail-closed).")
        self._protected_paths = tuple(normalize_path(p) for p in merged)
        self.touched_files: list[str] = []

    @property
    def protected_paths(self) -> tuple[str, ...]:
        """Etkin normalize edilmiş korumalı yol listesini döndürür."""
        return self._protected_paths

    def _assert_not_protected(self, target: Path) -> None:
        if not self._protected_paths:
            return
        resolved_target = target.resolve()
        for prot in self._protected_paths:
            pr = Path(prot).resolve()
            if resolved_target == pr or resolved_target.is_relative_to(pr):
                raise ProtectedPathError(f"Korunan yol ihlali engellendi: {target}")

    def execute_tool_call(self, name: str, raw_arguments: str | dict[str, Any]) -> str:
        """İzin listeli tek bir araç çağrısını çalıştırır; yetkisiz araçları reddeder."""
        if isinstance(raw_arguments, str):
            try:
                args = json.loads(raw_arguments) if raw_arguments.strip() else {}
            except json.JSONDecodeError as exc:
                return json.dumps({"ok": False, "error": f"Geçersiz JSON argümanı: {exc}"})
        else:
            args = dict(raw_arguments)

        if name == "list_files":
            subdir = str(args.get("subdir") or ".")
            try:
                target = validate_workspace_subpath(self._workspace_dir, subdir)
                self._assert_not_protected(target)
            except (WorkspaceBoundaryError, ProtectedPathError) as exc:
                return json.dumps({"ok": False, "error": str(exc)})
            if not target.is_dir():
                return json.dumps({"ok": False, "error": f"Dizin bulunamadı: {subdir}"})
            ws_real = Path(os.path.realpath(self._workspace_dir))
            items = sorted(
                p.relative_to(ws_real).as_posix()
                for p in target.iterdir()
                if p.name not in {".git", "__pycache__"}
            )
            return json.dumps({"ok": True, "entries": items[:200]})

        if name == "read_file":
            rel_path = str(args.get("path") or "").strip()
            if not rel_path:
                return json.dumps({"ok": False, "error": "'path' alanı zorunludur."})
            try:
                target = validate_workspace_subpath(self._workspace_dir, rel_path)
                self._assert_not_protected(target)
            except (WorkspaceBoundaryError, ProtectedPathError) as exc:
                return json.dumps({"ok": False, "error": str(exc)})
            if not target.is_file():
                return json.dumps({"ok": False, "error": f"Dosya bulunamadı: {rel_path}"})
            raw = target.read_bytes()[: self._max_file_bytes]
            return json.dumps({"ok": True, "content": redact_text(raw.decode("utf-8", errors="replace"))})

        if name == "write_file":
            rel_path = str(args.get("path") or "").strip()
            content = str(args.get("content") or "")
            if not rel_path:
                return json.dumps({"ok": False, "error": "'path' alanı zorunludur."})
            try:
                target = validate_workspace_subpath(self._workspace_dir, rel_path)
                self._assert_not_protected(target)
            except (WorkspaceBoundaryError, ProtectedPathError) as exc:
                return json.dumps({"ok": False, "error": str(exc)})
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            ws_real = Path(os.path.realpath(self._workspace_dir))
            rel_posix = target.relative_to(ws_real).as_posix()
            if rel_posix not in self.touched_files:
                self.touched_files.append(rel_posix)
            return json.dumps({"ok": True, "written": rel_posix, "bytes": len(content.encode("utf-8"))})

        return json.dumps(
            {
                "ok": False,
                "error": f"İzin verilmeyen veya bilinmeyen araç '{name}'. Terminal/shell komutları kapalıdır.",
            }
        )
