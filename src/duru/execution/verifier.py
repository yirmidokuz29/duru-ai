"""Görev tamamlama doğrulama (Verification) modülü.

Amaç:
    Bir sağlayıcı görevi bitirdiğini bildirse dahi, testler veya kabul
    kriterleri başarısızsa görevin `COMPLETED` olarak işaretlenmesini engellemek.

Çalışma Biçimi:
    Kayıtlı doğrulama kancalarını (ör. birim testi çalıştırıcı, beklenen dosya
    varlığı, sır taraması) çalıştırır ve toplu `VerificationSummary` döndürür.
"""

from __future__ import annotations

from collections.abc import Callable
import ast
import json
import os
from pathlib import Path
import re

from duru.core.errors import WorkspaceBoundaryError
from duru.data.lock_manager import validate_workspace_subpath
from duru.core.models import TaskEnvelope, VerificationCheckResult, VerificationSummary
from duru.governance.redaction import redact_text
from duru.execution.task_plan import artifact_check

VerificationHook = Callable[[TaskEnvelope, Path], VerificationCheckResult]


def _check_artifact_syntax(envelope, workspace, *, suffix, parse, name):
    files = [path for path in envelope.metadata["expected_files"] if Path(path).suffix.lower() == suffix]
    invalid = []
    for path in files:
        try:
            target = validate_workspace_subpath(workspace, path)
            parse(target.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, SyntaxError, WorkspaceBoundaryError):
            invalid.append(path)
    if not files:
        return VerificationCheckResult(name, False, f"{suffix} çıktısı belirtilmedi.")
    return VerificationCheckResult(name, not invalid, "Sözdizimi doğrulandı." if not invalid else ", ".join(invalid))


def _python_syntax(envelope, workspace):
    return _check_artifact_syntax(envelope, workspace, suffix=".py", parse=ast.parse, name="python_syntax")


def _json_syntax(envelope, workspace):
    return _check_artifact_syntax(envelope, workspace, suffix=".json", parse=json.loads, name="json_syntax")

_REFERENCED_FILE_RE = re.compile(
    r"(?<![A-Za-z0-9_:/\\.-])([A-Za-z0-9_./\\-]+\.(?:txt|md|py|json|toml|yaml|yml|html|css|js|ts|ps1|sh|sql|csv|xml|ini|cfg|log))(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)


def extract_referenced_filenames(envelope: TaskEnvelope) -> list[str]:
    """Görev hedefi ve kabul kriterlerinde açıkça geçen göreli dosya adlarını çıkarır."""
    texts = [envelope.goal, *envelope.acceptance_criteria]
    found: list[str] = []
    for text in texts:
        for match in _REFERENCED_FILE_RE.finditer(text or ""):
            candidate = match.group(1).strip().strip("'\"`").replace("\\", "/")
            if not candidate or candidate.startswith("/") or ":" in candidate or ".." in candidate.split("/"):
                continue
            if candidate not in found:
                found.append(candidate)
    return found


class VerificationRunner:
    """Görev sonu kalite ve güvenlik doğrulamalarını yürütür."""

    def __init__(self, hooks: list[VerificationHook] | None = None) -> None:
        self._hooks: list[VerificationHook] = list(hooks or [])
        self._named_hooks: dict[str, VerificationHook] = {"python_syntax": _python_syntax, "json_syntax": _json_syntax}

    def add_hook(self, hook: VerificationHook) -> None:
        """Yeni bir doğrulama kancası ekler."""
        self._hooks.append(hook)

    def register_check(self, name: str, hook: VerificationHook) -> None:
        if name in self._named_hooks:
            raise ValueError("Doğrulama adı zaten kayıtlı.")
        self._named_hooks[name] = hook

    def validate_check_names(self, names: list[str]) -> None:
        unknown = set(names) - self._named_hooks.keys()
        if unknown:
            raise ValueError("Bilinmeyen doğrulama kontrolü: " + ", ".join(sorted(unknown)))

    def verify(
        self,
        envelope: TaskEnvelope,
        workspace_dir: Path,
        *,
        provider_reported_success: bool,
        tool_round_files: list[str] | None = None,
    ) -> VerificationSummary:
        """Tüm doğrulama kontrollerini çalıştırır; biri bile kalırsa `passed=False` döner."""
        checks: list[VerificationCheckResult] = [
            VerificationCheckResult(
                name="provider_reported_success",
                passed=provider_reported_success,
                detail="Sağlayıcı başarı durumu bildirdi."
                if provider_reported_success
                else "Sağlayıcı başarı bildirmedi.",
            )
        ]

        expected_files = envelope.metadata.get("expected_files", [])
        allow_empty = bool(envelope.metadata.get("allow_empty_files", False))
        if tool_round_files is not None:
            valid_expected = isinstance(expected_files, list) and all(
                isinstance(path, str) and path.strip() for path in expected_files
            )
            inferred_targets = extract_referenced_filenames(envelope)
            has_evidence = bool(tool_round_files) and (expected_files == [] or valid_expected)
            checks[0] = VerificationCheckResult(
                name="tool_round_artifact_evidence",
                passed=has_evidence,
                detail=(
                    f"Araç turu sınırında oluşturulan dosyalar doğrulamaya alındı: {', '.join(tool_round_files)}"
                    if has_evidence
                    else "Araç turu sınırına ulaşıldı ancak doğrulanabilir dosya kanıtı bulunamadı."
                ),
            )
            combined_targets = [
                *(expected_files if valid_expected else []),
                *inferred_targets,
                *tool_round_files,
            ]
            expected_files = list(dict.fromkeys(combined_targets))
        if isinstance(expected_files, list) and expected_files:
            missing: list[str] = []
            unreadable_expected: list[str] = []
            flagged_expected: list[str] = []
            for rel in dict.fromkeys(map(str, expected_files)):
                try:
                    target = validate_workspace_subpath(workspace_dir, rel)
                    if not target.is_file():
                        missing.append(rel)
                        continue
                    raw = target.read_bytes()
                    if tool_round_files is not None:
                        content = raw.decode("utf-8-sig", errors="replace")
                        if (not allow_empty) and (not content.strip()):
                            unreadable_expected.append(rel)
                        if redact_text(content) != content:
                            flagged_expected.append(rel)
                except (OSError, ValueError, WorkspaceBoundaryError):
                    unreadable_expected.append(rel)
            detail_parts: list[str] = []
            if missing:
                detail_parts.append(f"Eksik dosyalar: {', '.join(missing)}")
            if unreadable_expected:
                detail_parts.append(f"Boş, geçersiz veya okunamayan dosyalar: {', '.join(unreadable_expected)}")
            if flagged_expected:
                detail_parts.append(f"Olası sır içeren dosyalar: {', '.join(flagged_expected)}")
            checks.append(
                VerificationCheckResult(
                    name="expected_files_exist",
                    passed=not (missing or unreadable_expected or flagged_expected),
                    detail="Tüm beklenen dosyalar mevcut ve okunabilir."
                    if not detail_parts
                    else redact_text(" | ".join(detail_parts)),
                )
            )

        checks.append(_scan_workspace_for_secrets(workspace_dir))
        artifacts = envelope.metadata.get("expected_artifact_sha256")
        if artifacts:
            checks.append(artifact_check(workspace_dir, artifacts))

        named = [self._named_hooks.get(name) for name in envelope.metadata.get("verification_checks", [])]
        if any(hook is None for hook in named):
            checks.append(VerificationCheckResult("registered_checks", False, "Kayıtlı kontrol bulunamadı."))
        for hook in [*self._hooks, *(hook for hook in named if hook is not None)]:
            try:
                checks.append(hook(envelope, workspace_dir))
            except Exception as exc:  # noqa: BLE001
                checks.append(
                    VerificationCheckResult(
                        name=getattr(hook, "__name__", "custom_hook"),
                        passed=False,
                        detail=f"Doğrulama kancası hata fırlattı: {redact_text(str(exc))}",
                    )
                )

        all_passed = all(c.passed for c in checks)
        failed_names = [c.name for c in checks if not c.passed]
        summary = (
            "Tüm doğrulama kontrolleri geçti."
            if all_passed
            else f"Doğrulama başarısız: {', '.join(failed_names)}"
        )
        return VerificationSummary(passed=all_passed, checks=checks, summary=summary)


def _scan_workspace_for_secrets(workspace_dir: Path) -> VerificationCheckResult:
    """Oluşturulan çalışma alanı dosyalarında açık metin sır bulunmadığını ve tüm dosyaların okunabildiğini doğrular."""
    if not workspace_dir.is_dir():
        return VerificationCheckResult(
            name="workspace_secret_hygiene",
            passed=True,
            detail="Çalışma alanı henüz oluşturulmamış.",
        )

    flagged: list[str] = []
    unreadable: list[str] = []
    def record_walk_error(_exc: OSError) -> None:
        unreadable.append("Çalışma alanında dizin taraması başarısız.")

    for root_str, dirs, files in os.walk(workspace_dir, onerror=record_walk_error, followlinks=False):
        root = Path(root_str)
        for name in sorted(set(dirs + files) - {".git", "__pycache__"}):
            rel = (root / name).relative_to(workspace_dir).as_posix()
            try:
                target = validate_workspace_subpath(workspace_dir, rel)
                if name in dirs:
                    continue
                if not target.is_file():
                    unreadable.append(rel)
                    continue
                raw = target.read_bytes()
            except (OSError, ValueError, WorkspaceBoundaryError):
                unreadable.append(rel)
                if name in dirs:
                    dirs.remove(name)
                continue
            text = raw.decode("utf-8", errors="ignore")
            if redact_text(text) != text:
                flagged.append(rel)
        dirs[:] = sorted(set(dirs) - {".git", "__pycache__"})

    detail_parts: list[str] = []
    if flagged:
        detail_parts.append(f"Olası sır içeren dosyalar: {', '.join(flagged)}")
    if unreadable:
        detail_parts.append(f"Okunamayan dosyalar (güvenlik gereği reddedildi): {', '.join(unreadable)}")

    return VerificationCheckResult(
        name="workspace_secret_hygiene",
        passed=(not flagged) and (not unreadable),
        detail="Çalışma alanı dosyalarında açık sır tespit edilmedi ve tüm dosyalar okundu."
        if not detail_parts
        else " | ".join(detail_parts),
    )
