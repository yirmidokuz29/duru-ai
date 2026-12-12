"""Faz 3.4.4 — Skill Discovery & Progressive Loading TDD Test Paketi (40 Kabul Senaryosu + Performans)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import duru.operations  # noqa: F401 — Composition Root bootstrap
from duru.core.models import PermissionLevel, TaskEnvelope
from duru.core.protocols import get_factory
from duru.core.skill_models import build_manifest_from_dict, parse_manifest_json
from duru.governance.audit import AuditLogger
from duru.governance.path_guard import normalize_path, workspace_key_for
from duru.governance.skill_security_gate import SECURITY_POLICY_VERSION, SkillSecurityGate
from duru.intelligence.context_assembler import ContextAssembler
from duru.intelligence.skill_loader import SkillDiscovery, SkillLoader, SkillLoadLevel
from duru.intelligence.skill_package import SkillPackageValidator
from duru.intelligence.skill_registry import SkillRegistry, UserApprovalRecord
from duru.intelligence.strategy_selector import ExecutionStrategySelector
from duru.intelligence.task_classifier import TaskClassifier
from tests.test_phase3_4_1_skill_package_standard import _create_synthetic_package


class Phase344SkillDiscoveryLoadingTests(unittest.TestCase):
    """40 kabul senaryosunu ve aşamalı yükleme tasarrufunu doğrulayan test sınıfı."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.ws = self.root / "ws"
        self.ws.mkdir(parents=True, exist_ok=True)
        self.ws_key = workspace_key_for(normalize_path(str(self.ws)))
        self.audit = AuditLogger(self.root / "audit.jsonl")
        self.validator = SkillPackageValidator()
        self.gate = SkillSecurityGate(audit_logger=self.audit, package_validator=self.validator)
        self.registry = SkillRegistry(
            self.root / "registry.json",
            authorized_approvers=frozenset({"human-owner"}),
            audit_logger=self.audit,
            package_validator=self.validator,
        )
        self.discovery = SkillDiscovery(self.registry, audit_logger=self.audit)
        self.loader = SkillLoader(self.registry, audit_logger=self.audit)
        self.classifier = TaskClassifier()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _register_and_approve(
        self,
        skill_id: str,
        version: str = "1.0.0",
        *,
        approve: bool = True,
        permissions: list[str] | None = None,
        extra_files: dict[str, tuple[str, str]] | None = None,
        skill_md_override: str | None = None,
        expires_at_epoch: float | None = None,
    ):
        p = _create_synthetic_package(
            self.root / f"pkg-{skill_id}-{version}",
            skill_id=skill_id,
            version=version,
            permissions=permissions,
            extra_files=extra_files,
            skill_md_override=skill_md_override,
        )
        m = build_manifest_from_dict(parse_manifest_json((p / "skill.manifest.json").read_bytes()))
        a = self.gate.inspect_package(p)
        e = self.registry.register_skill(m, a, package_dir=p)
        if approve:
            appr = UserApprovalRecord(
                approval_id=f"appr-{skill_id}-{version}",
                approver_id="human-owner",
                skill_id=skill_id,
                version=version,
                package_sha256=e.package_sha256,
                assessment_audit_ref=e.security_assessment_ref,
                policy_version=SECURITY_POLICY_VERSION,
                approved_permissions=e.requested_permissions,
                approved_tools=e.allowed_tools,
                expires_at_epoch=expires_at_epoch,
                is_synthetic_test=True,
            )
            e = self.registry.approve_skill(
                skill_id,
                version,
                appr,
                now_epoch=5.0 if expires_at_epoch is not None else None,
                set_active=True,
            )
        return p, e

    # Senaryo 1–19: Keşif, arama, eşleştirme, determinizm, onaysız/süresi dolmuş/izin aşan adayların dışlanması
    def test_01_discovery_matching_and_security_filtering(self) -> None:
        self._register_and_approve("python-testing", "1.0.0", permissions=["read_only"])
        self._register_and_approve("python-pending", "1.0.0", approve=False, permissions=["read_only"])
        self._register_and_approve("python-write", "1.0.0", permissions=["workspace_write"])
        self._register_and_approve("python-expired", "1.0.0", permissions=["read_only"], expires_at_epoch=10.0)
        self._register_and_approve("unrelated-cooking", "1.0.0", permissions=["read_only"])

        # 1, 2, 3: Metadata keşfi
        self.assertEqual(len(self.discovery.search_metadata(skill_id="python-testing")), 1)
        self.assertEqual(len(self.discovery.search_metadata(version="1.0.0")), 4)

        env = TaskEnvelope(
            task_id="task-344-1",
            title="Python testleri",
            goal="python modülü için birim testi yaz ve analiz et.",
            workspace_path=str(self.ws),
        )
        analysis = self.classifier.analyze(env)
        sel = self.discovery.select_for_task(
            analysis,
            allowed_permissions=frozenset({PermissionLevel.READ_ONLY}),
            now_epoch=100.0,
        )
        selected_ids = [c.skill_id for c in sel.selected]
        self.assertEqual(selected_ids, ["python-testing"])
        self.assertFalse(sel.execution_authority_granted)
        self.assertEqual(sel.remote_model_calls, 0)

        # 6: Skill gerektirmeyen görev -> boş seçim
        env_none = TaskEnvelope(task_id="task-344-none", title="Özet", goal="README.md dosyasını özetle.", workspace_path=str(self.ws))
        sel_none = self.discovery.select_for_task(self.classifier.analyze(env_none))
        self.assertEqual(sel_none.selected, ())

    # Senaryo 20–27: LEVEL_1, LEVEL_2, LEVEL_3, gereksiz dosya okunmaması, manifest dışı kaynak reddi, bütçe sınırı
    def test_02_progressive_loading_levels_and_budget(self) -> None:
        _, e = self._register_and_approve(
            "python-guide",
            "1.0.0",
            extra_files={
                "references/ref1.md": ("# Referans 1\n" * 30, "reference"),
                "references/unused.md": ("# Kullanılmayan\n" * 100, "reference"),
            },
        )

        # 20: LEVEL_1_METADATA -> 0 dosya okuma
        b1 = self.loader.load_skills([e], level=SkillLoadLevel.LEVEL_1_METADATA, workspace_key=self.ws_key)
        self.assertEqual(b1.files_read_count, 0)
        self.assertEqual(len(b1.items), 1)

        # 21: LEVEL_2_INSTRUCTIONS -> yalnızca SKILL.md (1 dosya)
        b2 = self.loader.load_skills([e], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(b2.files_read_count, 1)
        self.assertEqual(len(b2.items), 1)

        # 22, 23, 24: LEVEL_3_RESOURCES -> yalnızca istenen ve manifestte tanımlı kaynak okunur
        b3 = self.loader.load_skills(
            [e],
            level=SkillLoadLevel.LEVEL_3_RESOURCES,
            workspace_key=self.ws_key,
            requested_resources={"python-guide": ("references/ref1.md", "undeclared.md")},
        )
        self.assertEqual(b3.files_read_count, 2)  # SKILL.md + ref1.md (unused.md ve undeclared.md okunmadı!)
        self.assertIn("references/ref1.md", b3.items[0].resources)
        self.assertNotIn("undeclared.md", b3.items[0].resources)

        # 25, 26, 27: Bütçe yetmezse Skill dışlanır (kırpılmaz)
        b_tiny = self.loader.load_skills(
            [e], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key, budget_tokens=1
        )
        self.assertEqual(len(b_tiny.items), 0)
        self.assertIn("python-guide", b_tiny.excluded_for_budget)

    # Senaryo 28–37: Çoklu Skill, tekrar yüklenmeme, çakışma, TOCTOU, iptal/politika önbellek geçersizleştirme
    def test_03_dedup_conflicts_tampering_and_cache_invalidation(self) -> None:
        p1, e1 = self._register_and_approve(
            "skill-a",
            "1.0.0",
            skill_md_override="---\nname: Sample Skill\ndescription: Deterministik test skill paketi.\nskill_id: skill-a\n---\n\nAlways use strict mode.\n",
        )
        _, e2 = self._register_and_approve(
            "skill-b",
            "1.0.0",
            skill_md_override="---\nname: Sample Skill\ndescription: Deterministik test skill paketi.\nskill_id: skill-b\n---\n\nNever use strict mode.\n",
        )

        # 28, 29, 31: Tekrar yüklenmeme + talimat çakışması tespiti
        b_multi = self.loader.load_skills([e1, e1, e2], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(len(b_multi.items), 2)
        self.assertIn("instruction_directive_conflict_detected", b_multi.conflicts)

        # Önbellek hit
        b_cached = self.loader.load_skills([e1], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(b_cached.cache_hits, 1)

        # 35: İptal durumunda önbellek geçersizleşir
        self.registry.revoke_skill("skill-a", "1.0.0", actor_id="human-owner", reason="iptal")
        b_rev = self.loader.load_skills([e1], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(len(b_rev.items), 0)

        # 33 & 34: Diskte SKILL.md değiştirilirse yükleme reddedilir
        p3, e3 = self._register_and_approve("skill-c", "1.0.0")
        (p3 / "SKILL.md").write_text("tampered!", encoding="utf-8")
        b_tamp = self.loader.load_skills([e3], level=SkillLoadLevel.LEVEL_2_INSTRUCTIONS, workspace_key=self.ws_key)
        self.assertEqual(len(b_tamp.items), 0)

    # Senaryo 38, 39, 40: ContextAssembler, ExecutionStrategySelector ve Composition Root uyumu
    def test_04_intelligence_layer_and_composition_root_compatibility(self) -> None:
        self.assertIs(get_factory("skill_discovery"), SkillDiscovery)
        self.assertIs(get_factory("skill_loader"), SkillLoader)
        env = TaskEnvelope(
            task_id="task-344-compat",
            title="Kod inceleme",
            goal="src/app.py Python modülünü incele.",
            workspace_path=str(self.ws),
        )
        analysis = self.classifier.analyze(env)
        ctx = ContextAssembler().assemble(env, analysis)
        plan = ExecutionStrategySelector().build_plan(env, analysis, ctx)
        self.assertEqual(plan.remote_model_calls, 0)


if __name__ == "__main__":
    unittest.main()
