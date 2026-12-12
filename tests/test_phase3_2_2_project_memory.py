"""Faz 3.2.2 — Project Memory Foundation test paketi (TDD)."""

from __future__ import annotations

import sqlite3
import threading
import tempfile
import unittest
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.models import DuruPaths
from duru.core.protocols import MemoryStoreProtocol, get_factory
from duru.data.memory_store import ProjectMemoryStore
from duru.data.project_memory import (
    ProjectMemoryError,
    ProjectMemoryIsolationError,
    ProjectMemoryV2Store,
    ProjectRecord,
    ProjectStatus,
)
from duru.data.task_store import DatabaseHandle
from duru.data.working_memory import WorkingMemoryStore
from duru.governance.path_guard import normalize_path, workspace_key_for


class TestPhase322ProjectMemory(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.paths = DuruPaths(self.root)
        self.db = DatabaseHandle(self.paths.db_path)
        self.store = ProjectMemoryV2Store(self.db)
        self.working_store = WorkingMemoryStore(self.db)
        self.ws_a = self.root / "workspace_alpha"
        self.ws_b = self.root / "workspace_beta"
        self.ws_a.mkdir(parents=True, exist_ok=True)
        self.ws_b.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # 1. Proje oluşturma
    def test_01_create_project(self) -> None:
        rec = self.store.create_project(
            "proj-duru-v2",
            self.ws_a,
            project_name="Duru.ai V2",
            description="Yerel çoklu sağlayıcı orkestratör",
            architecture_summary="9 modüllü sıfır bağımlılıklı mimari",
        )
        self.assertIsInstance(rec, ProjectRecord)
        self.assertEqual(rec.project_id, "proj-duru-v2")
        self.assertEqual(rec.workspace_key, workspace_key_for(normalize_path(self.ws_a)))
        self.assertEqual(rec.project_status, ProjectStatus.ACTIVE)
        self.assertEqual(rec.project_name, "Duru.ai V2")
        self.assertIsNone(rec.archived_at)

        fetched = self.store.get_project("proj-duru-v2", self.ws_a)
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched.project_id, "proj-duru-v2")
        self.assertEqual(fetched.architecture_summary, "9 modüllü sıfır bağımlılıklı mimari")

    # 2. Proje bilgisi güncelleme
    def test_02_update_project(self) -> None:
        self.store.create_project(
            "proj-upd",
            self.ws_a,
            project_name="Eski Ad",
            description="İlk açıklama",
        )
        updated = self.store.update_project(
            "proj-upd",
            self.ws_a,
            project_name="Yeni Ad",
            description="Güncel açıklama",
            architecture_summary="Güncel mimari özeti",
            project_status=ProjectStatus.PAUSED,
        )
        self.assertEqual(updated.project_name, "Yeni Ad")
        self.assertEqual(updated.description, "Güncel açıklama")
        self.assertEqual(updated.architecture_summary, "Güncel mimari özeti")
        self.assertEqual(updated.project_status, ProjectStatus.PAUSED)

    # 3. Proje kararı, açık iş ve tamamlanan aşama kaydetme
    def test_03_record_decision_open_item_and_milestone(self) -> None:
        self.store.create_project("proj-dec", self.ws_a, project_name="Karar Projesi")
        dec = self.store.record_decision(
            "proj-dec",
            self.ws_a,
            title="ADR-001 Sıfır Bağımlılık",
            decision="Harici Python paketi kullanılmayacak.",
            rationale="Taşınabilirlik ve güvenlik",
        )
        self.assertEqual(dec.entry_type, "decision")
        self.assertEqual(dec.title, "ADR-001 Sıfır Bağımlılık")

        open_item = self.store.record_open_item(
            "proj-dec",
            self.ws_a,
            title="SQLite FTS5 doğrulaması",
            details="Faz 3.3 öncesinde çalışma zamanı testi yapılacak.",
        )
        self.assertEqual(open_item.entry_type, "open_item")

        milestone = self.store.record_milestone(
            "proj-dec",
            self.ws_a,
            title="Faz 3.2.1 Tamamlandı",
            summary="Working Memory 131/131 testle doğrulandı.",
        )
        self.assertEqual(milestone.entry_type, "milestone")

    # 4. Proje geçmişini geri çağırma
    def test_04_get_project_history(self) -> None:
        self.store.create_project("proj-hist", self.ws_a, project_name="Geçmiş Projesi")
        self.store.record_decision("proj-hist", self.ws_a, title="K1", decision="D1")
        self.store.record_open_item("proj-hist", self.ws_a, title="A1", details="Açık iş")
        self.store.record_milestone("proj-hist", self.ws_a, title="M1", summary="Aşama 1")

        all_history = self.store.get_project_history("proj-hist", self.ws_a)
        self.assertEqual(len(all_history), 3)

        only_decisions = self.store.get_project_history(
            "proj-hist", self.ws_a, entry_type="decision"
        )
        self.assertEqual(len(only_decisions), 1)
        self.assertEqual(only_decisions[0].title, "K1")

    # 5. Workspace izolasyonu
    def test_05_workspace_isolation(self) -> None:
        self.store.create_project("proj-iso", self.ws_a, project_name="Alpha Projesi")
        with self.assertRaises(ProjectMemoryIsolationError):
            self.store.get_project("proj-iso", self.ws_b)
        with self.assertRaises(ProjectMemoryIsolationError):
            self.store.update_project("proj-iso", self.ws_b, project_name="Hacked")
        with self.assertRaises(ProjectMemoryIsolationError):
            self.store.record_decision("proj-iso", self.ws_b, title="X", decision="Y")
        with self.assertRaises(ProjectMemoryIsolationError):
            self.store.get_project_history("proj-iso", self.ws_b)
        with self.assertRaises(ProjectMemoryIsolationError):
            self.store.archive_project("proj-iso", self.ws_b)

    # 6. Geçersiz project_id reddi
    def test_06_invalid_project_id_rejected(self) -> None:
        for bad_id in ("", "   ", "../escape", "bad/id", "bad id with spaces", "@invalid"):
            with self.assertRaises(ValueError):
                self.store.create_project(bad_id, self.ws_a, project_name="Geçersiz")

    # 7. Working Memory ilişkisi (kontrollü ilişkilendirme, otomatik aktarım yok)
    def test_07_working_memory_controlled_link(self) -> None:
        self.store.create_project("proj-wm", self.ws_a, project_name="WM Entegre Proje")
        wm = self.working_store.create_context(
            "task-wm-1",
            self.ws_a,
            context={"goal": "Geçici görev bağlamı", "scratch": "otomatik aktarılmamalı"},
        )
        # Working Memory oluşturulması Project Memory'ye otomatik kayıt düşmemeli
        self.assertEqual(len(self.store.get_project_history("proj-wm", self.ws_a)), 0)

        # Kontrollü ilişkilendirme
        link = self.store.link_working_memory(
            "proj-wm",
            self.ws_a,
            working_record=wm,
            summary="Görev projeye kontrollü bağlandı.",
        )
        self.assertEqual(link.entry_type, "task_link")
        self.assertEqual(link.related_task_id, "task-wm-1")
        self.assertNotIn("scratch", link.content)

        # Farklı workspace'teki WorkingMemoryRecord ilişkilendirilememeli
        wm_other = self.working_store.create_context("task-wm-b", self.ws_b, context={"goal": "B"})
        with self.assertRaises(ProjectMemoryIsolationError):
            self.store.link_working_memory(
                "proj-wm", self.ws_a, working_record=wm_other, summary="Çapraz deneme"
            )

    # 8. Proje arşivleme
    def test_08_archive_project_blocks_active_mutations(self) -> None:
        self.store.create_project("proj-arch", self.ws_a, project_name="Arşivlenecek")
        archived = self.store.archive_project("proj-arch", self.ws_a, reason="Faz tamamlandı")
        self.assertEqual(archived.project_status, ProjectStatus.ARCHIVED)
        self.assertIsNotNone(archived.archived_at)

        # Arşivlenmiş projeye aktif güncelleme veya karar ekleme reddedilmeli
        with self.assertRaises(ProjectMemoryError):
            self.store.update_project("proj-arch", self.ws_a, description="Değiştir")
        with self.assertRaises(ProjectMemoryError):
            self.store.record_decision("proj-arch", self.ws_a, title="K", decision="D")

        # Aktif bağlam sorgusunda arşivli proje dönmemeli
        ctx = self.store.get_context(workspace_key_for(normalize_path(self.ws_a)), budget=10)
        ids = [p["project_id"] for p in ctx["active_projects"]]
        self.assertNotIn("proj-arch", ids)

    # 9. Arşivden geri yükleme
    def test_09_restore_archived_project(self) -> None:
        self.store.create_project("proj-res", self.ws_a, project_name="Geri Yüklenecek")
        self.store.archive_project("proj-res", self.ws_a, reason="Geçici arşiv")
        restored = self.store.restore_project("proj-res", self.ws_a)
        self.assertEqual(restored.project_status, ProjectStatus.ACTIVE)
        self.assertIsNone(restored.archived_at)

        # Geri yüklendikten sonra tekrar güncelleme yapılabilmeli
        updated = self.store.update_project("proj-res", self.ws_a, description="Yeniden aktif")
        self.assertEqual(updated.description, "Yeniden aktif")

    # 10. Eşzamanlı erişim
    def test_10_concurrent_access(self) -> None:
        self.store.create_project("proj-conc", self.ws_a, project_name="Eşzamanlı Proje")
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                self.store.record_decision(
                    "proj-conc",
                    self.ws_a,
                    title=f"Karar-{idx}",
                    decision=f"İçerik-{idx}",
                )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        history = self.store.get_project_history("proj-conc", self.ws_a, limit=50)
        self.assertEqual(len(history), 10)

    # 11. Atomik güncelleme ve bozuk kayıt dayanıklılığı
    def test_11_atomic_update_and_corrupted_record_resilience(self) -> None:
        self.store.create_project("proj-atom", self.ws_a, project_name="Atomik Proje")
        # Geçersiz proje adı güncellemesi reddedilmeli ve önceki kayıt bozulmamalı
        with self.assertRaises(ValueError):
            self.store.update_project("proj-atom", self.ws_a, project_name="   ")
        after_fail = self.store.get_project("proj-atom", self.ws_a)
        assert after_fail is not None
        self.assertEqual(after_fail.project_name, "Atomik Proje")

        # Bozuk metadata_json enjeksiyonu okumayı çökertmemeli
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE projects SET metadata_json = '{bozuk-json' WHERE project_id = ?",
                ("proj-atom",),
            )
            conn.commit()
        safe = self.store.get_project("proj-atom", self.ws_a)
        assert safe is not None
        self.assertEqual(safe.metadata, {})

    # 12. Hassas bilgi maskeleme
    def test_12_sensitive_data_redaction(self) -> None:
        secret = "sk-proj-1234567890ABCDEFGHIJKLMN"
        rec = self.store.create_project(
            "proj-sec",
            self.ws_a,
            project_name="Güvenli Proje",
            description=f"API key sızıntısı: {secret}",
        )
        self.assertNotIn(secret, rec.description)

        dec = self.store.record_decision(
            "proj-sec",
            self.ws_a,
            title="Token Kararı",
            decision=f"Kullanılan anahtar: {secret}",
        )
        self.assertNotIn(secret, str(dec.content))

    # 13. AI-Memory V2 salt okunur sınırı
    def test_13_ai_memory_v2_readonly_boundary(self) -> None:
        with self.assertRaises(ProjectMemoryError):
            self.store.put("ai_memory", "kirmizi_kural", {"workspace_path": str(self.ws_a)})
        with self.assertRaises(ProjectMemoryError):
            self.store.query("ai_memory", "kural")

    # 14. Composition Root ve MemoryStoreProtocol uyumluluğu
    def test_14_composition_root_and_protocol_compliance(self) -> None:
        factory = get_factory("project_memory_v2")
        self.assertIs(factory, ProjectMemoryV2Store)
        self.assertIsInstance(self.store, MemoryStoreProtocol)

        # Protocol put/query/get_context doğrulaması
        self.store.put(
            "project",
            "proj-proto",
            {
                "workspace_path": str(self.ws_a),
                "project_name": "Protokol Projesi",
                "description": "MemoryStoreProtocol üzerinden oluşturuldu",
            },
        )
        results = self.store.query("project", "Protokol")
        self.assertGreaterEqual(len(results), 1)
        ctx = self.store.get_context(workspace_key_for(normalize_path(self.ws_a)), budget=5)
        self.assertEqual(ctx["workspace_key"], workspace_key_for(normalize_path(self.ws_a)))
        self.assertGreaterEqual(len(ctx["active_projects"]), 1)

    # 15. Mevcut SQLite DB üzerinde şema/migration uyumluluğu ve eski tabloların korunması
    def test_15_existing_db_schema_migration_preserves_legacy_tables(self) -> None:
        legacy_db_path = self.root / "legacy_duru_state.db"
        ws_norm = normalize_path(self.ws_a)
        ws_key = workspace_key_for(ws_norm)

        # Yalnızca eski project_memory ve working_memory tabloları içeren mevcut DB simülasyonu
        conn = sqlite3.connect(str(legacy_db_path))
        try:
            conn.executescript(
                """
                CREATE TABLE project_memory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    workspace_key TEXT NOT NULL,
                    workspace_path TEXT NOT NULL,
                    task_id TEXT,
                    entry_type TEXT NOT NULL,
                    content_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE working_memory (
                    task_id TEXT PRIMARY KEY,
                    workspace_key TEXT NOT NULL,
                    workspace_path TEXT NOT NULL,
                    status TEXT NOT NULL,
                    context_json TEXT NOT NULL,
                    checkpoint_json TEXT,
                    handoff_version INTEGER NOT NULL DEFAULT 0,
                    current_provider TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                INSERT INTO project_memory (workspace_key, workspace_path, task_id, entry_type, content_json, created_at)
                VALUES (?, ?, 'legacy-task-1', 'decision', '{"summary": "eski karar", "touched_files": ["a.py"]}', '2026-12-10T10:00:00Z')
                """,
                (ws_key, ws_norm),
            )
            conn.execute(
                """
                INSERT INTO working_memory (task_id, workspace_key, workspace_path, status, context_json, checkpoint_json, handoff_version, current_provider, created_at, updated_at)
                VALUES ('legacy-wm-1', ?, ?, 'active', '{"step": "legacy_active"}', NULL, 0, 'ollama_local', '2026-12-10T10:00:00Z', '2026-12-10T10:05:00Z')
                """,
                (ws_key, ws_norm),
            )
            conn.commit()
        finally:
            conn.close()

        # Mevcut veritabanı üzerinde DatabaseHandle başlat (şema uyumluluğu / migration)
        migrated_db = DatabaseHandle(legacy_db_path)

        # Yeni projects ve project_entries tabloları güvenli oluşturulmuş olmalı
        with migrated_db.connect() as mconn:
            tables = {
                row["name"]
                for row in mconn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertIn("projects", tables)
        self.assertIn("project_entries", tables)
        self.assertIn("project_memory", tables)
        self.assertIn("working_memory", tables)

        # Eski project_memory verisi korunmuş olmalı
        legacy_pm = ProjectMemoryStore(migrated_db, self.root / "legacy_snapshot.json")
        snap = legacy_pm.get_snapshot(self.ws_a)
        self.assertEqual(len(snap["recent_entries"]), 1)
        self.assertEqual(snap["recent_entries"][0]["task_id"], "legacy-task-1")
        self.assertEqual(snap["known_files"], ["a.py"])

        # Eski working_memory verisi korunmuş olmalı
        legacy_wm = WorkingMemoryStore(migrated_db)
        wm_rec = legacy_wm.get_task_context("legacy-wm-1", self.ws_a)
        self.assertIsNotNone(wm_rec)
        assert wm_rec is not None
        self.assertEqual(wm_rec.context["step"], "legacy_active")

        # Aynı DB'de yeni ProjectMemoryV2Store sorunsuz çalışmalı
        v2_store = ProjectMemoryV2Store(migrated_db)
        proj = v2_store.create_project("proj-migrated", self.ws_a, project_name="Migrated Project")
        self.assertEqual(proj.project_id, "proj-migrated")


if __name__ == "__main__":
    unittest.main()
