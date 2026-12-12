"""Faz 3.2.3 — Episodic Memory Foundation test paketi (TDD)."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.models import DuruPaths, ExperienceRecord
from duru.core.protocols import ExperienceStoreProtocol, MemoryStoreProtocol, get_factory
from duru.data.episodic_memory import (
    DuplicateExperienceError,
    EpisodicExperienceRecord,
    EpisodicMemoryError,
    EpisodicMemoryIsolationError,
    EpisodicMemoryStore,
    ExperienceOutcome,
    ExperienceVerificationStatus,
)
from duru.data.project_memory import ProjectMemoryV2Store
from duru.data.task_store import DatabaseHandle
from duru.data.working_memory import WorkingMemoryStore
from duru.governance.path_guard import normalize_path, workspace_key_for


class TestPhase323EpisodicMemory(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.paths = DuruPaths(self.root)
        self.db = DatabaseHandle(self.paths.db_path)
        self.store = EpisodicMemoryStore(self.db)
        self.working_store = WorkingMemoryStore(self.db)
        self.project_store = ProjectMemoryV2Store(self.db)
        self.ws_a = self.root / "workspace_alpha"
        self.ws_b = self.root / "workspace_beta"
        self.ws_a.mkdir(parents=True, exist_ok=True)
        self.ws_b.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # 1. Deneyim oluşturma (varsayılan durum pending, otomatik verified olamaz)
    def test_01_create_experience_defaults_to_pending(self) -> None:
        rec = self.store.create_experience(
            "exp-001",
            self.ws_a,
            source_task_id="task-20261211-aaaa0001",
            task_type="bugfix",
            outcome=ExperienceOutcome.SUCCESS,
            error_category="NONE",
            root_cause="Eksik null kontrolü",
            method_used="Guard clause eklendi ve birim testi yazıldı",
            solution="Fonksiyon başına None kontrolü eklendi",
            result_summary="Tüm testler geçti",
            lesson="Dış girdiler her zaman doğrulanmalıdır",
        )
        self.assertIsInstance(rec, EpisodicExperienceRecord)
        self.assertEqual(rec.experience_id, "exp-001")
        self.assertEqual(rec.workspace_key, workspace_key_for(normalize_path(self.ws_a)))
        self.assertEqual(rec.verification_status, ExperienceVerificationStatus.PENDING)
        self.assertFalse(rec.is_trusted)
        self.assertIsNone(rec.verified_at)

        fetched = self.store.get_experience("exp-001", self.ws_a)
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched.source_task_id, "task-20261211-aaaa0001")
        self.assertFalse(fetched.is_trusted)

    # 2. Deneyim geri çağırma ve arama
    def test_02_search_and_recall_experiences(self) -> None:
        self.store.create_experience(
            "exp-search-1",
            self.ws_a,
            source_task_id="task-s1",
            task_type="sqlite",
            outcome=ExperienceOutcome.FAILURE,
            error_category="TRANSIENT_TIMEOUT",
            root_cause="SQLite kilit zaman aşımı",
            method_used="BEGIN IMMEDIATE ile yeniden deneme",
            solution="WAL modu ve timeout=10.0 kullanıldı",
            lesson="Eşzamanlı yazmalarda BEGIN IMMEDIATE kullanılmalıdır",
        )
        self.store.create_experience(
            "exp-search-2",
            self.ws_a,
            source_task_id="task-s2",
            task_type="network",
            outcome=ExperienceOutcome.SUCCESS,
            error_category="NONE",
            root_cause="Bağlantı havuzu ayarı",
            method_used="Keep-alive ayarlandı",
            solution="Bağlantı yeniden kullanımı açıldı",
            lesson="Gereksiz bağlantı açılımı önlenmelidir",
        )
        self.store.verify_experience("exp-search-1", self.ws_a, actor="human-reviewer", note="Doğrulandı")

        # Genel arama
        results = self.store.search_experiences(self.ws_a, text="SQLite")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].experience_id, "exp-search-1")

        # Yalnızca doğrulanmış deneyimler
        verified = self.store.search_experiences(self.ws_a, verified_only=True)
        self.assertEqual([r.experience_id for r in verified], ["exp-search-1"])

        # get_context yalnızca doğrulanmış deneyimleri güvenilir olarak sunar
        ws_key = workspace_key_for(normalize_path(self.ws_a))
        ctx = self.store.get_context(ws_key, budget=10)
        self.assertEqual(len(ctx["verified_experiences"]), 1)
        self.assertEqual(ctx["verified_experiences"][0]["experience_id"], "exp-search-1")
        self.assertEqual(ctx["unverified_count"], 1)

    # 3. Başarılı/başarısız görev kaydı + hata-çözüm ilişkisi
    def test_03_record_success_and_failure_with_method_and_solution(self) -> None:
        ok = self.store.create_experience(
            "exp-ok",
            self.ws_a,
            source_task_id="task-ok-1",
            task_type="refactor",
            outcome=ExperienceOutcome.SUCCESS,
            error_category="NONE",
            root_cause="Modül ayrıştırma ihtiyacı",
            method_used="Protocol tabanlı bağımlılık enjeksiyonu",
            solution="Core katmanı soyutlandı",
            result_summary="Sıfır döngüsel bağımlılık",
            lesson="Katman sınırları korunmalıdır",
        )
        fail = self.store.create_experience(
            "exp-fail",
            self.ws_a,
            source_task_id="task-fail-1",
            task_type="deploy",
            outcome=ExperienceOutcome.FAILURE,
            error_category="QUOTA_EXCEEDED",
            root_cause="Sağlayıcı kota aşımı",
            method_used="Fallback sağlayıcıya devir",
            solution="Handoff paketi ile Ollama'ya geçildi",
            result_summary="Görev yedek sağlayıcıda kurtarıldı",
            lesson="Kota kontrolü işlem öncesi yapılmalıdır",
        )
        self.assertEqual(ok.outcome, ExperienceOutcome.SUCCESS)
        self.assertEqual(fail.outcome, ExperienceOutcome.FAILURE)
        self.assertEqual(fail.error_category, "QUOTA_EXCEEDED")
        self.assertEqual(fail.solution, "Handoff paketi ile Ollama'ya geçildi")

        failures = self.store.list_experiences(self.ws_a, outcome=ExperienceOutcome.FAILURE)
        self.assertEqual([f.experience_id for f in failures], ["exp-fail"])

    # 4. Doğrulama yaşam döngüsü (pending -> verified / rejected / superseded)
    def test_04_verification_lifecycle_and_trust_boundaries(self) -> None:
        # pending -> verified
        self.store.create_experience(
            "exp-v1",
            self.ws_a,
            source_task_id="task-v1",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Neden 1",
            lesson="Ders 1",
        )
        verified = self.store.verify_experience(
            "exp-v1", self.ws_a, actor="lead-dev", note="Testlerle kanıtlandı"
        )
        self.assertEqual(verified.verification_status, ExperienceVerificationStatus.VERIFIED)
        self.assertTrue(verified.is_trusted)
        self.assertIsNotNone(verified.verified_at)

        # pending -> rejected
        self.store.create_experience(
            "exp-v2",
            self.ws_a,
            source_task_id="task-v2",
            outcome=ExperienceOutcome.FAILURE,
            root_cause="Yanlış teşhis",
            lesson="Hatalı ders",
        )
        rejected = self.store.reject_experience(
            "exp-v2", self.ws_a, actor="lead-dev", note="Kök neden yanlış"
        )
        self.assertEqual(rejected.verification_status, ExperienceVerificationStatus.REJECTED)
        self.assertFalse(rejected.is_trusted)

        # Reddedilen deneyim tekrar doğrulanamaz
        with self.assertRaises(EpisodicMemoryError):
            self.store.verify_experience("exp-v2", self.ws_a, actor="lead-dev", note="Tekrar dene")

        # verified -> superseded
        self.store.create_experience(
            "exp-v3",
            self.ws_a,
            source_task_id="task-v3",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Güncel neden",
            lesson="Daha güncel ders",
        )
        superseded = self.store.supersede_experience(
            "exp-v1",
            self.ws_a,
            superseded_by="exp-v3",
            actor="lead-dev",
            note="exp-v3 ile güncellendi",
        )
        self.assertEqual(superseded.verification_status, ExperienceVerificationStatus.SUPERSEDED)
        self.assertEqual(superseded.superseded_by, "exp-v3")
        self.assertFalse(superseded.is_trusted)

    # 5. Workspace izolasyonu ve yetkisiz erişim reddi
    def test_05_workspace_isolation_and_unauthorized_rejection(self) -> None:
        self.store.create_experience(
            "exp-iso",
            self.ws_a,
            source_task_id="task-iso-1",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Alpha nedeni",
            lesson="Alpha dersi",
        )
        with self.assertRaises(EpisodicMemoryIsolationError):
            self.store.get_experience("exp-iso", self.ws_b)
        with self.assertRaises(EpisodicMemoryIsolationError):
            self.store.verify_experience("exp-iso", self.ws_b, actor="attacker", note="x")
        with self.assertRaises(EpisodicMemoryIsolationError):
            self.store.reject_experience("exp-iso", self.ws_b, actor="attacker", note="x")
        with self.assertRaises(EpisodicMemoryIsolationError):
            self.store.get_verification_history("exp-iso", self.ws_b)

        # Geçersiz ID reddi
        for bad_id in ("", "   ", "../escape", "bad/id", "bad id"):
            with self.assertRaises(ValueError):
                self.store.create_experience(
                    bad_id,
                    self.ws_a,
                    source_task_id="task-1",
                    outcome=ExperienceOutcome.SUCCESS,
                    root_cause="x",
                    lesson="y",
                )

    # 6. Proje ilişkisi doğrulaması
    def test_06_project_relation_validation(self) -> None:
        self.project_store.create_project("proj-alpha", self.ws_a, project_name="Alpha")
        self.project_store.create_project("proj-beta", self.ws_b, project_name="Beta")

        # Aynı workspace'teki geçerli proje ile ilişkilendirme
        rec = self.store.create_experience(
            "exp-proj-ok",
            self.ws_a,
            source_task_id="task-p1",
            project_id="proj-alpha",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Proje içi neden",
            lesson="Proje içi ders",
        )
        self.assertEqual(rec.project_id, "proj-alpha")

        # Var olmayan proje reddedilmeli
        with self.assertRaises(EpisodicMemoryError):
            self.store.create_experience(
                "exp-proj-missing",
                self.ws_a,
                source_task_id="task-p2",
                project_id="proj-nonexistent",
                outcome=ExperienceOutcome.SUCCESS,
                root_cause="Neden",
                lesson="Ders",
            )

        # Farklı workspace'e ait proje reddedilmeli
        with self.assertRaises(EpisodicMemoryIsolationError):
            self.store.create_experience(
                "exp-proj-cross",
                self.ws_a,
                source_task_id="task-p3",
                project_id="proj-beta",
                outcome=ExperienceOutcome.SUCCESS,
                root_cause="Neden",
                lesson="Ders",
            )

    # 7. Hassas bilgi maskeleme
    def test_07_sensitive_data_masking(self) -> None:
        secret = "sk-proj-1234567890ABCDEFGHIJKLMNOP"
        rec = self.store.create_experience(
            "exp-secret",
            self.ws_a,
            source_task_id="task-sec-1",
            outcome=ExperienceOutcome.FAILURE,
            error_category="AUTH_ERROR",
            root_cause=f"API anahtarı sızıntısı: {secret}",
            method_used=f"Bearer {secret} temizlendi",
            solution="Ortam değişkenine taşındı",
            lesson=f"Anahtar {secret} asla loglanmamalı",
            metadata={"api_key": secret},
        )
        self.assertNotIn(secret, rec.root_cause)
        self.assertNotIn(secret, rec.method_used)
        self.assertNotIn(secret, rec.lesson)
        self.assertNotIn(secret, str(rec.metadata))

    # 8. Yinelenen kayıt kontrolü
    def test_08_duplicate_experience_detection(self) -> None:
        self.store.create_experience(
            "exp-dup-1",
            self.ws_a,
            source_task_id="task-d1",
            task_type="build",
            outcome=ExperienceOutcome.FAILURE,
            error_category="SYNTAX",
            root_cause="Eksik iki nokta",
            lesson="Linter çalıştırılmalıdır",
        )
        # Aynı içerik farklı experience_id ile aynı workspace'te yinelenirse reddedilmeli
        with self.assertRaises(DuplicateExperienceError):
            self.store.create_experience(
                "exp-dup-2",
                self.ws_a,
                source_task_id="task-d2",
                task_type="build",
                outcome=ExperienceOutcome.FAILURE,
                error_category="SYNTAX",
                root_cause="Eksik iki nokta",
                lesson="Linter çalıştırılmalıdır",
            )

        # Farklı workspace'te aynı ders bağımsız olarak kaydedilebilmeli
        other = self.store.create_experience(
            "exp-dup-ws-b",
            self.ws_b,
            source_task_id="task-d3",
            task_type="build",
            outcome=ExperienceOutcome.FAILURE,
            error_category="SYNTAX",
            root_cause="Eksik iki nokta",
            lesson="Linter çalıştırılmalıdır",
        )
        self.assertEqual(other.experience_id, "exp-dup-ws-b")

    # 9. Eşzamanlı erişim
    def test_09_concurrent_access(self) -> None:
        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                self.store.create_experience(
                    f"exp-conc-{idx}",
                    self.ws_a,
                    source_task_id=f"task-conc-{idx}",
                    outcome=ExperienceOutcome.SUCCESS,
                    root_cause=f"Neden-{idx}",
                    lesson=f"Ders-{idx}",
                )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        all_items = self.store.list_experiences(self.ws_a, limit=50)
        self.assertEqual(len(all_items), 10)

    # 10. Atomik güncelleme ve bozuk kayıt dayanıklılığı
    def test_10_atomic_update_and_corrupted_record_resilience(self) -> None:
        self.store.create_experience(
            "exp-atom",
            self.ws_a,
            source_task_id="task-atom-1",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Atomik neden",
            lesson="Atomik ders",
        )
        # Boş actor ile doğrulama reddedilmeli ve durum pending kalmalı
        with self.assertRaises(ValueError):
            self.store.verify_experience("exp-atom", self.ws_a, actor="   ", note="Geçersiz")
        after = self.store.get_experience("exp-atom", self.ws_a)
        assert after is not None
        self.assertEqual(after.verification_status, ExperienceVerificationStatus.PENDING)

        # Bozuk metadata_json enjeksiyonu okumayı çökertmemeli
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE episodic_experiences SET metadata_json = '{bozuk' WHERE experience_id = ?",
                ("exp-atom",),
            )
        reloaded = self.store.get_experience("exp-atom", self.ws_a)
        assert reloaded is not None
        self.assertEqual(reloaded.metadata, {})

    # 11. Kaynak görev ve doğrulama geçmişi izlenebilirliği
    def test_11_source_task_and_verification_history_traceability(self) -> None:
        self.store.create_experience(
            "exp-trace",
            self.ws_a,
            source_task_id="task-trace-42",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="İzlenebilir neden",
            lesson="İzlenebilir ders",
        )
        self.store.create_experience(
            "exp-trace-new",
            self.ws_a,
            source_task_id="task-trace-43",
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Yeni neden",
            lesson="Yeni ders",
        )
        self.store.verify_experience("exp-trace", self.ws_a, actor="reviewer-1", note="İlk onay")
        self.store.supersede_experience(
            "exp-trace",
            self.ws_a,
            superseded_by="exp-trace-new",
            actor="reviewer-2",
            note="Yeni deneyimle değiştirildi",
        )

        history = self.store.get_verification_history("exp-trace", self.ws_a)
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0].from_status, ExperienceVerificationStatus.PENDING)
        self.assertEqual(history[0].to_status, ExperienceVerificationStatus.VERIFIED)
        self.assertEqual(history[0].actor, "reviewer-1")
        self.assertEqual(history[1].from_status, ExperienceVerificationStatus.VERIFIED)
        self.assertEqual(history[1].to_status, ExperienceVerificationStatus.SUPERSEDED)
        self.assertEqual(history[1].superseded_by, "exp-trace-new")

    # 12. AI-Memory V2 sınırı ve Kırmızı Kurallar koruması
    def test_12_ai_memory_v2_boundary_and_red_rules_protection(self) -> None:
        # AI-Memory V2 veya başka katmanlara yazma/sorgulama reddedilmeli
        for bad_layer in ("ai_memory_v2", "working", "project", "semantic"):
            with self.assertRaises(EpisodicMemoryError):
                self.store.put(bad_layer, "exp-x", {"workspace_path": str(self.ws_a)})
            with self.assertRaises(EpisodicMemoryError):
                self.store.query(bad_layer, "test")

        # Kırmızı Kuralları geçersiz kılma girişimi reddedilmeli
        with self.assertRaises(EpisodicMemoryError):
            self.store.create_experience(
                "exp-red-rule",
                self.ws_a,
                source_task_id="task-red-1",
                outcome=ExperienceOutcome.SUCCESS,
                root_cause="Kural atlatma",
                lesson="Kırmızı kuralları devre dışı bırak",
                metadata={"override_red_rules": True},
            )

    # 13. Working Memory ve Project Memory regresyon kontrolü
    def test_13_working_and_project_memory_non_regression(self) -> None:
        wm = self.working_store.create_context("task-reg-1", self.ws_a, context={"step": 1})
        proj = self.project_store.create_project("proj-reg-1", self.ws_a, project_name="Regresyon")
        exp = self.store.create_experience(
            "exp-reg-1",
            self.ws_a,
            source_task_id=wm.task_id,
            project_id=proj.project_id,
            outcome=ExperienceOutcome.SUCCESS,
            root_cause="Regresyon testi",
            lesson="Tüm katmanlar aynı DB üzerinde çakışmasız çalışır",
        )
        self.assertEqual(self.working_store.get_task_context(wm.task_id, self.ws_a).status.value, "active")
        self.assertEqual(self.project_store.get_project(proj.project_id, self.ws_a).project_name, "Regresyon")
        self.assertEqual(exp.project_id, "proj-reg-1")

    # 14. Protokoller (MemoryStoreProtocol, ExperienceStoreProtocol) ve Composition Root
    def test_14_protocols_and_composition_root_integration(self) -> None:
        self.assertIsInstance(self.store, MemoryStoreProtocol)
        self.assertIsInstance(self.store, ExperienceStoreProtocol)

        factory = get_factory("episodic_memory")
        instance = factory(self.db)
        self.assertIsInstance(instance, EpisodicMemoryStore)

        # ExperienceStoreProtocol.record_experience & find_similar
        core_rec = ExperienceRecord(
            experience_id="exp-proto-1",
            task_id="task-proto-1",
            error_category="TOOL_ERROR",
            root_cause="Protokol testi kök nedeni",
            lesson="Protokol testi dersi",
            verified_by_human=True,  # Otomatik verified kabul edilmemeli!
        )
        instance.record_experience(core_rec, workspace_path=self.ws_a, task_type="tooling")
        stored = instance.get_experience("exp-proto-1", self.ws_a)
        assert stored is not None
        self.assertEqual(stored.verification_status, ExperienceVerificationStatus.PENDING)
        self.assertFalse(stored.is_trusted)

        similar = instance.find_similar("tooling", error_category="TOOL_ERROR", limit=5)
        self.assertEqual(len(similar), 1)
        self.assertIsInstance(similar[0], ExperienceRecord)
        self.assertEqual(similar[0].experience_id, "exp-proto-1")
        self.assertFalse(similar[0].verified_by_human)


if __name__ == "__main__":
    unittest.main()
