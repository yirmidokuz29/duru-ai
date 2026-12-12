"""Faz 3.2.4 — AI-Memory V2 Read-Only Integration test paketi (TDD)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.models import DuruPaths
from duru.core.protocols import MemoryStoreProtocol, get_factory
from duru.data.ai_memory_reader import (
    AiMemoryDocument,
    AiMemoryIntegrityError,
    AiMemoryMalformedDocumentError,
    AiMemoryReadOnlyError,
    AiMemorySourceError,
    AiMemoryV2Reader,
    ContextPriority,
)
from duru.data.episodic_memory import EpisodicMemoryStore, ExperienceOutcome
from duru.data.project_memory import ProjectMemoryV2Store
from duru.data.task_store import DatabaseHandle
from duru.data.working_memory import WorkingMemoryStore
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.intelligence.ai_memory_startup import DOCUMENTS
from tests._ai_memory_fixture import stage_synthetic_ai_memory


def _build_synthetic_v2_source(target: Path, test_case: unittest.TestCase) -> None:
    """Test izolasyonu için sentetik AI-Memory V2 başlangıç belgelerini geçici klasöre kurar."""
    stage_synthetic_ai_memory(target, test_case, documents=DOCUMENTS)
    (target / "AGENTS.md").write_text(
        "# AI-Memory V2 giriş noktası\n\n"
        "İlk olarak [Kırmızı Kuralı](AI/01_Baslangic_Protokolu.md) oku.\n",
        encoding="utf-8",
    )
    (target / "AI" / "00_AI_Kullanim_Kurallari.md").write_text(
        "# AI Kullanım Kuralları\n\nSalt okunur kurallar.\n",
        encoding="utf-8",
    )
    op_dir = target / "Operasyonel"
    op_dir.mkdir(parents=True, exist_ok=True)
    (op_dir / "Plan.md").write_text(
        "# Operasyonel Plan\n\nGörev akışı ve [Profil](../AI/Iletisim/K2_Iletisim_Calisma.md).\n",
        encoding="utf-8",
    )
    (target / "AI" / "K7_Projeler.md").write_text(
        "# Projeler Profili\n\nİlgili operasyonel dosya: [Plan](../Operasyonel/Plan.md)\n",
        encoding="utf-8",
    )


class TestPhase324AiMemoryReader(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.source = self.root / "ai_memory_v2_fixture"
        _build_synthetic_v2_source(self.source, self)
        self.reader = AiMemoryV2Reader(self.source)
        self.ws_a = self.root / "ws_alpha"
        self.ws_b = self.root / "ws_beta"
        self.ws_a.mkdir(parents=True, exist_ok=True)
        self.ws_b.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # 1. Salt okunur erişim ve yetkisiz yazma girişiminin engellenmesi
    def test_01_read_only_access_and_unauthorized_write_blocked(self) -> None:
        doc = self.reader.read_document("AGENTS.md")
        self.assertIsInstance(doc, AiMemoryDocument)
        self.assertEqual(doc.relative_path, "AGENTS.md")
        self.assertEqual(len(doc.sha256), 64)

        with self.assertRaises(AiMemoryReadOnlyError):
            self.reader.put("ai_memory_v2", "AGENTS.md", {"content": "hacked"})
        with self.assertRaises(AiMemoryReadOnlyError):
            self.reader.put("working", "task-1", {"content": "hacked"})

    # 2. SHA-256 bütünlük doğrulaması
    def test_02_sha256_integrity_verification(self) -> None:
        snapshot = self.reader.verify_integrity()
        self.assertTrue(snapshot.red_rules_verified)
        self.assertEqual(len(snapshot.composite_sha256), 64)
        self.assertIn("AI/01_Baslangic_Protokolu.md", snapshot.file_digests)

    # 3. Değişmiş dosyanın tespiti
    def test_03_tampered_or_modified_file_detection(self) -> None:
        before = self.reader.verify_integrity()

        # Operasyonel olmayan genel talimat dosyasında değişiklik tespiti
        gen_path = self.source / "AI" / "Genel_Talimatlar.md"
        gen_path.write_text(gen_path.read_text(encoding="utf-8") + "\n# Ek satır\n", encoding="utf-8")
        diff = self.reader.detect_changes(before)
        self.assertIn("AI/Genel_Talimatlar.md", diff["modified"])

        # Kırmızı Kural protokolü bozulursa güvenli duruş (AiMemoryIntegrityError)
        proto_path = self.source / "AI" / "01_Baslangic_Protokolu.md"
        proto_path.write_text("# Bozuk Protokol\n", encoding="utf-8")
        with self.assertRaises(AiMemoryIntegrityError):
            self.reader.verify_integrity()

    # 4. Eksik kaynak güvenli duruşu
    def test_04_missing_source_safe_halt(self) -> None:
        missing_reader = AiMemoryV2Reader(self.root / "nonexistent_ai_memory")
        with self.assertRaises(AiMemorySourceError):
            missing_reader.verify_integrity()

        # Zorunlu başlangıç dosyası silinirse
        (self.source / "AI" / "01_Baslangic_Protokolu.md").unlink()
        with self.assertRaises(AiMemorySourceError):
            self.reader.verify_integrity()

    # 5. Bozuk Markdown reddi
    def test_05_corrupted_markdown_rejected(self) -> None:
        bad_md = self.source / "Operasyonel" / "Bozuk.md"
        bad_md.write_text("# Başlık\n```python\nunclosed fence\n", encoding="utf-8")
        with self.assertRaises(AiMemoryMalformedDocumentError):
            self.reader.read_document("Operasyonel/Bozuk.md")

        null_md = self.source / "Operasyonel" / "NullByte.md"
        null_md.write_bytes(b"# Baslik\x00bozuk")
        with self.assertRaises(AiMemoryMalformedDocumentError):
            self.reader.read_document("Operasyonel/NullByte.md")

    # 6. Profil dosyası çözümleme
    def test_06_profile_file_resolution(self) -> None:
        profile = self.reader.resolve_profile("K7_Projeler")
        self.assertEqual(profile.relative_path, "AI/K7_Projeler.md")
        self.assertEqual(profile.priority, ContextPriority.PROFILE)

        comm = self.reader.resolve_profile("K2_Iletisim_Calisma")
        self.assertEqual(comm.relative_path, "AI/Iletisim/K2_Iletisim_Calisma.md")

    # 7. Operasyonel dosya yönlendirme ve yol dışına çıkış engeli
    def test_07_operational_file_routing_and_path_traversal_blocked(self) -> None:
        profile = self.reader.resolve_profile("K7_Projeler")
        routed = self.reader.resolve_operational_targets(profile)
        self.assertEqual([d.relative_path for d in routed], ["Operasyonel/Plan.md"])

        # Dışarı kaçan yol reddedilmeli
        with self.assertRaises(AiMemorySourceError):
            self.reader.read_document("../ws_alpha/escape.md")

    # 8. Bağlam öncelik yönetimi ve Kırmızı Kurallar üstünlüğü
    def test_08_context_priority_and_red_rules_supremacy(self) -> None:
        ws_key = workspace_key_for(normalize_path(self.ws_a))
        ctx = self.reader.get_context(ws_key, budget=10)
        self.assertTrue(ctx["read_only"])
        self.assertTrue(ctx["red_rules_enforced"])
        self.assertEqual(ctx["priority_order"][0], ContextPriority.RED_RULE.value)
        self.assertGreaterEqual(len(ctx["documents"]), 1)
        self.assertEqual(ctx["documents"][0]["priority"], ContextPriority.RED_RULE.value)

    # 9. Workspace izolasyonu ve dosya kopyalamama
    def test_09_workspace_isolation_and_no_file_copy(self) -> None:
        ws_a_key = workspace_key_for(normalize_path(self.ws_a))
        ws_b_key = workspace_key_for(normalize_path(self.ws_b))
        ctx_a = self.reader.get_context(ws_a_key, budget=5)
        ctx_b = self.reader.get_context(ws_b_key, budget=5)
        self.assertEqual(ctx_a["workspace_key"], ws_a_key)
        self.assertEqual(ctx_b["workspace_key"], ws_b_key)
        # Workspace dizinlerine hiçbir dosya kopyalanmamış olmalı
        self.assertEqual(list(self.ws_a.iterdir()), [])
        self.assertEqual(list(self.ws_b.iterdir()), [])

    # 10. Working / Project / Episodic Memory uyumluluğu
    def test_10_working_project_episodic_memory_compatibility(self) -> None:
        paths = DuruPaths(self.root / "runtime_data")
        db = DatabaseHandle(paths.db_path)
        wm = WorkingMemoryStore(db)
        pm = ProjectMemoryV2Store(db)
        em = EpisodicMemoryStore(db)

        wm.create_context("task-compat-1", self.ws_a, context={"goal": "Uyumluluk"})
        pm.create_project("proj-compat-1", self.ws_a, project_name="Uyumlu Proje")
        em.create_experience(
            "exp-compat-1",
            self.ws_a,
            source_task_id="task-compat-1",
            project_id="proj-compat-1",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Test",
            lesson="Tüm katmanlar uyumlu",
        )
        ws_key = workspace_key_for(normalize_path(self.ws_a))
        ai_ctx = self.reader.get_context(ws_key, budget=5)
        self.assertTrue(ai_ctx["red_rules_enforced"])
        self.assertEqual(wm.get_task_context("task-compat-1", self.ws_a).status.value, "active")
        self.assertEqual(pm.get_project("proj-compat-1", self.ws_a).project_name, "Uyumlu Proje")
        self.assertEqual(em.get_experience("exp-compat-1", self.ws_a).project_id, "proj-compat-1")

    # 11. Composition Root ve MemoryStoreProtocol entegrasyonu
    def test_11_composition_root_and_protocol_integration(self) -> None:
        self.assertIsInstance(self.reader, MemoryStoreProtocol)
        factory = get_factory("ai_memory_reader")
        instance = factory(self.source)
        self.assertIsInstance(instance, AiMemoryV2Reader)
        hits = instance.query("ai_memory_v2", "Kırmızı", limit=5)
        self.assertGreaterEqual(len(hits), 1)


if __name__ == "__main__":
    unittest.main()
