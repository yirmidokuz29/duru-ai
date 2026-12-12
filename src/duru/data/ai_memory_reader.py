"""Faz 3.2.4 — AI-Memory V2 Read-Only Integration (`duru.data.ai_memory_reader`).

Amaç:
    Duru.ai'nin yetkili AI-Memory V2 yerel kaynağıyla tamamen salt okunur
    (read-only), SHA-256 bütünlük doğrulamalı, profil/operasyonel yönlendirmeli
    ve Kırmızı Kurallar üstünlüğünü koruyan biçimde bütünleşmesini sağlamak.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from duru.core.errors import DuruError
from duru.core.models import utc_now_iso
from duru.governance.ai_memory_trust import validate as validate_red_protocol
from duru.governance.redaction import redact_object, redact_text

REQUIRED_DOCUMENTS: tuple[str, ...] = (
    "AI/01_Baslangic_Protokolu.md",
    "AI/Genel_Talimatlar.md",
    "AI/Ozel_Talimatlar/00_Konu_Katalogu.md",
    "AI/Iletisim/K2_Iletisim_Calisma.md",
)

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")
_WIKI_LINK_RE = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]")
_CODE_FENCE_RE = re.compile(r"^\s*```", re.MULTILINE)


class AiMemoryError(DuruError):
    """AI-Memory V2 Reader genel hatası."""


class AiMemoryReadOnlyError(AiMemoryError):
    """AI-Memory V2 üzerine yazma girişimi engellendiğinde fırlatılır."""


class AiMemorySourceError(AiMemoryError):
    """AI-Memory V2 kaynağı eksik, erişilemez veya yol dışına taşıyorsa fırlatılır."""


class AiMemoryIntegrityError(AiMemoryError):
    """SHA-256 veya Kırmızı Kural bütünlük doğrulaması başarısız olduğunda fırlatılır."""


class AiMemoryMalformedDocumentError(AiMemoryError):
    """Bozuk UTF-8, null bayt veya kapanmamış Markdown yapısı tespit edildiğinde fırlatılır."""


class ContextPriority(StrEnum):
    """Bağlam öncelik hiyerarşisi (üst seviye alt seviyeyi daima ezer)."""

    RED_RULE = "red_rule"
    GENERAL_INSTRUCTION = "general_instruction"
    SPECIAL_INSTRUCTION = "special_instruction"
    PROFILE = "profile"
    OPERATIONAL = "operational"


PRIORITY_ORDER: tuple[ContextPriority, ...] = (
    ContextPriority.RED_RULE,
    ContextPriority.GENERAL_INSTRUCTION,
    ContextPriority.SPECIAL_INSTRUCTION,
    ContextPriority.PROFILE,
    ContextPriority.OPERATIONAL,
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_markdown_content(raw_bytes: bytes, rel_path: str) -> str:
    if b"\x00" in raw_bytes:
        raise AiMemoryMalformedDocumentError(f"Null bayt içeren bozuk belge: {rel_path}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AiMemoryMalformedDocumentError(f"Geçersiz UTF-8 belge: {rel_path}") from exc
    if not text.strip():
        raise AiMemoryMalformedDocumentError(f"Boş Markdown belgesi: {rel_path}")
    fence_count = len(_CODE_FENCE_RE.findall(text))
    if fence_count % 2 != 0:
        raise AiMemoryMalformedDocumentError(
            f"Kapanmamış kod bloğu (```) tespit edildi: {rel_path}"
        )
    return text.replace("\r\n", "\n")


def _classify_priority(rel_path: str) -> ContextPriority:
    norm = rel_path.replace("\\", "/")
    if norm == "AI/01_Baslangic_Protokolu.md":
        return ContextPriority.RED_RULE
    if norm in ("AI/Genel_Talimatlar.md", "AI/00_AI_Kullanim_Kurallari.md", "AGENTS.md"):
        return ContextPriority.GENERAL_INSTRUCTION
    if norm.startswith("AI/Ozel_Talimatlar/"):
        return ContextPriority.SPECIAL_INSTRUCTION
    if norm.startswith("AI/Iletisim/") or re.match(r"^AI/K\d+_.+\.md$", norm):
        return ContextPriority.PROFILE
    return ContextPriority.OPERATIONAL


@dataclass(frozen=True)
class AiMemoryDocument:
    """Salt okunur ve SHA-256 doğrulamalı tek bir AI-Memory V2 belgesi."""

    relative_path: str
    priority: ContextPriority
    sha256: str
    content: str
    read_at: str

    def to_dict(self, *, include_content: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "relative_path": self.relative_path,
            "priority": self.priority.value,
            "sha256": self.sha256,
            "read_at": self.read_at,
        }
        if include_content:
            payload["content"] = redact_text(self.content)
        return dict(redact_object(payload))


@dataclass(frozen=True)
class SourceVersionSnapshot:
    """AI-Memory V2 kaynağının belirli bir andaki SHA-256 sürüm özeti."""

    source_root: str
    composite_sha256: str
    file_digests: dict[str, str]
    red_rules_verified: bool
    verified_at: str


class AiMemoryV2Reader:
    """AI-Memory V2 için tamamen salt okunur (read-only) okuyucu ve bağlam çözümleyici.

    - Hiçbir dosya yazmaz, silmez, taşımaz veya kopyalamaz.
    - `git pull` veya otomatik senkronizasyon çalıştırmaz.
    - Her okuma öncesinde yol sınırı (`is_relative_to`) ve Markdown bütünlüğü denetler.
    - Kırmızı Kural protokolünü `duru.governance.ai_memory_trust.validate` ile SHA-256 doğrular.
    """

    def __init__(self, source_root: Path | str | None = None) -> None:
        raw = source_root if source_root is not None else os.environ.get("DURU_AI_MEMORY_ROOT", "")
        if not str(raw).strip():
            raise AiMemorySourceError(
                "AI-Memory V2 kaynak yolu belirtilmedi (source_root veya DURU_AI_MEMORY_ROOT gerekli)."
            )
        self._source_root = Path(raw)

    @property
    def source_root(self) -> Path:
        return self._source_root

    def _resolve_root(self) -> Path:
        try:
            root = self._source_root.resolve(strict=True)
        except OSError as exc:
            raise AiMemorySourceError(f"AI-Memory V2 kaynağı erişilemiyor: {self._source_root}") from exc
        if not root.is_dir():
            raise AiMemorySourceError(f"AI-Memory V2 kaynağı bir dizin değil: {root}")
        return root

    def _resolve_safe_file(self, relative_path: str) -> tuple[Path, str]:
        root = self._resolve_root()
        cleaned = unquote(str(relative_path)).strip().replace("\\", "/")
        if not cleaned or cleaned.startswith("/") or ".." in Path(cleaned).parts:
            raise AiMemorySourceError(f"Geçersiz veya depo dışı AI-Memory yolu: {relative_path!r}")
        try:
            candidate = (root / cleaned).resolve(strict=True)
        except OSError as exc:
            raise AiMemorySourceError(f"AI-Memory dosyası bulunamadı: {relative_path!r}") from exc
        if not candidate.is_relative_to(root) or not candidate.is_file():
            raise AiMemorySourceError(f"Depo dışı veya dosya olmayan yol: {relative_path!r}")
        rel = candidate.relative_to(root).as_posix()
        return candidate, rel

    def read_document(self, relative_path: str) -> AiMemoryDocument:
        path, rel = self._resolve_safe_file(relative_path)
        raw_bytes = path.read_bytes()
        text = _validate_markdown_content(raw_bytes, rel)
        return AiMemoryDocument(
            relative_path=rel,
            priority=_classify_priority(rel),
            sha256=_sha256_text(text),
            content=text,
            read_at=utc_now_iso(),
        )

    def verify_integrity(self) -> SourceVersionSnapshot:
        """Zorunlu AI-Memory V2 dosyalarını okur ve Kırmızı Kural SHA-256 doğrulaması yapar."""
        root = self._resolve_root()
        digests: dict[str, str] = {}
        protocol_text: str | None = None

        for rel in REQUIRED_DOCUMENTS:
            doc = self.read_document(rel)
            digests[doc.relative_path] = doc.sha256
            if doc.relative_path == "AI/01_Baslangic_Protokolu.md":
                protocol_text = doc.content

        for optional in ("AGENTS.md", "AI/00_AI_Kullanim_Kurallari.md"):
            if (root / optional).is_file():
                doc = self.read_document(optional)
                digests[doc.relative_path] = doc.sha256

        if protocol_text is None:
            raise AiMemorySourceError("AI/01_Baslangic_Protokolu.md bulunamadı.")
        try:
            validate_red_protocol(protocol_text)
        except ValueError as exc:
            raise AiMemoryIntegrityError(f"Kırmızı Kural bütünlük doğrulaması başarısız: {exc}") from exc

        composite_input = "\n".join(f"{k}:{digests[k]}" for k in sorted(digests))
        return SourceVersionSnapshot(
            source_root=str(root),
            composite_sha256=_sha256_text(composite_input),
            file_digests=digests,
            red_rules_verified=True,
            verified_at=utc_now_iso(),
        )

    def detect_changes(self, previous: SourceVersionSnapshot) -> dict[str, list[str]]:
        """Önceki doğrulanmış anlık görüntüye göre eklenen, silinen ve değişen dosyaları bildirir."""
        current = self.verify_integrity()
        prev_keys = set(previous.file_digests)
        curr_keys = set(current.file_digests)
        added = sorted(curr_keys - prev_keys)
        removed = sorted(prev_keys - curr_keys)
        modified = sorted(
            k for k in (prev_keys & curr_keys) if previous.file_digests[k] != current.file_digests[k]
        )
        return {"added": added, "removed": removed, "modified": modified}

    def resolve_profile(self, profile_name: str) -> AiMemoryDocument:
        """Profil adını (`K7_Projeler`, `K2_Iletisim_Calisma` vb.) salt okunur olarak çözümler."""
        name = str(profile_name).strip()
        if not name or "/" in name or "\\" in name or ".." in name:
            raise AiMemorySourceError(f"Geçersiz profil adı: {profile_name!r}")
        filename = name if name.endswith(".md") else f"{name}.md"
        root = self._resolve_root()
        candidates = (f"AI/{filename}", f"AI/Iletisim/{filename}")
        for rel in candidates:
            if (root / rel).is_file():
                return self.read_document(rel)
        raise AiMemorySourceError(f"Profil dosyası bulunamadı: {profile_name!r}")

    def resolve_operational_targets(self, source_doc: AiMemoryDocument) -> list[AiMemoryDocument]:
        """Bir profil veya talimat belgesindeki Markdown/Wiki bağlantılarını operasyonel dosyalara yönlendirir."""
        root = self._resolve_root()
        base_dir = (root / source_doc.relative_path).parent
        targets: list[AiMemoryDocument] = []
        seen: set[str] = set()

        raw_links = list(_MD_LINK_RE.findall(source_doc.content)) + list(
            _WIKI_LINK_RE.findall(source_doc.content)
        )
        for raw_link in raw_links:
            link = unquote(raw_link).strip()
            if not link or link.startswith(("http://", "https://", "mailto:")):
                continue
            candidate_path = (base_dir / link) if not link.startswith("AI/") else (root / link)
            try:
                resolved = candidate_path.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                continue
            rel = resolved.relative_to(root).as_posix()
            if rel in seen or rel == source_doc.relative_path:
                continue
            seen.add(rel)
            targets.append(self.read_document(rel))
        return targets

    # ------------------------------------------------------------------
    # MemoryStoreProtocol implementation (STRICTLY READ-ONLY)
    # ------------------------------------------------------------------

    def put(self, layer: str, key: str, payload: dict[str, Any], tags: tuple[str, ...] = ()) -> None:
        raise AiMemoryReadOnlyError(
            f"AI-Memory V2 salt okunurdur; yazma girişimi reddedildi (layer={layer!r}, key={key!r})."
        )

    def query(self, layer: str, text: str, limit: int = 10) -> list[dict[str, Any]]:
        if layer != "ai_memory_v2":
            raise AiMemoryError(
                f"AiMemoryV2Reader yalnızca 'ai_memory_v2' katmanını sorgular; reddedilen: {layer!r}"
            )
        self.verify_integrity()
        needle = text.strip().lower()
        results: list[dict[str, Any]] = []
        for rel in REQUIRED_DOCUMENTS:
            doc = self.read_document(rel)
            if not needle or needle in doc.content.lower() or needle in doc.relative_path.lower():
                results.append(doc.to_dict(include_content=False))
            if len(results) >= max(1, int(limit)):
                break
        return results

    def get_context(self, workspace_key: str, budget: int) -> dict[str, Any]:
        snapshot = self.verify_integrity()
        docs: list[AiMemoryDocument] = [self.read_document(rel) for rel in REQUIRED_DOCUMENTS]
        priority_rank = {p: idx for idx, p in enumerate(PRIORITY_ORDER)}
        docs.sort(key=lambda d: priority_rank.get(d.priority, 99))
        capped = docs[: max(1, min(int(budget), len(docs)))]
        return {
            "workspace_key": workspace_key,
            "read_only": True,
            "red_rules_enforced": snapshot.red_rules_verified,
            "source_version_sha256": snapshot.composite_sha256,
            "priority_order": [p.value for p in PRIORITY_ORDER],
            "documents": [d.to_dict(include_content=False) for d in capped],
        }
