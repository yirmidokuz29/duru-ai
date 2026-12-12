"""Ortak görev/handoff prompt oluşturucu ve güvenilmez çıktı yardımcısı.

Amaç:
    Sağlayıcılar arası görev devrinde (`HandoffPacket`) orijinal komut,
    görev kimliği, tamamlanan ve kalan adımlar, dosya doğrulama özetleri,
    test sonuçları, son hata ve kabul kriterlerini tutarlı biçimde biçimlendirmek.

Çalışma Biçimi:
    Sağlayıcı çıktılarının yönetici komutu olarak yorumlanmasını engellemek için
    yalnızca veri bağlamı üretir; hiçbir sağlayıcı metnini otomatik kabuk komutu
    olarak çalıştırmaz.
"""

from __future__ import annotations

import json
from pathlib import Path

from duru.data.handoff import snapshot_workspace_files
from duru.core.models import HandoffPacket, TaskEnvelope
from duru.governance.redaction import redact_text


def build_provider_prompt(envelope: TaskEnvelope, handoff: HandoffPacket | None) -> str:
    """Görev zarfı ve varsa `HandoffPacket` bilgisinden standart yürütme promptu üretir."""
    lines = [
        f"Gorev Kimligi: {envelope.task_id}",
        f"Baslik: {redact_text(envelope.title)}",
        f"Orijinal Komut / Hedef: {redact_text(envelope.goal)}",
        f"Calisma Alani: {envelope.workspace_path}",
    ]

    if envelope.acceptance_criteria:
        lines.append("Kabul Kriterleri:")
        lines.extend(f"- {redact_text(c)}" for c in envelope.acceptance_criteria)

    if handoff is None:
        if envelope.planned_steps:
            lines.append("Planlanan Adimlar:")
            lines.extend(f"- {redact_text(s)}" for s in envelope.planned_steps)
    else:
        lines.extend(
            [
                "",
                f"--- DEVİR BİLGİSİ (Handoff v{handoff.handoff_version}) ---",
                f"Onceki Saglayici: {handoff.previous_provider}",
                f"Onceki Durma Nedeni ({handoff.failure_category}): {redact_text(handoff.failure_reason)}",
                "Tamamlanan Adimlar (TEKRARLAMA):",
            ]
        )
        if handoff.completed_steps:
            lines.extend(f"- {redact_text(s)}" for s in handoff.completed_steps)
        else:
            lines.append("- Henuz tamamlanan adim yok.")

        lines.append("Kalan Adimlar (BUNLARI TAMAMLA):")
        if handoff.remaining_steps:
            lines.extend(f"- {redact_text(s)}" for s in handoff.remaining_steps)
        else:
            lines.append("- Hedefe ulasmak icin gereken kalan isi tamamla.")

        if handoff.touched_files:
            lines.append("Mevcut Dosyalar ve SHA-256 Ozetleri (KORU):")
            for rel in handoff.touched_files:
                digest = handoff.file_checksums.get(rel, "-")
                lines.append(f"- {rel} (sha256={digest})")

        if handoff.test_results:
            lines.append("Son Test / Dogrulama Sonuclari:")
            lines.append(json.dumps(handoff.test_results, ensure_ascii=False))

        if handoff.last_output_summary:
            lines.append(f"Onceki Ozet: {redact_text(handoff.last_output_summary)}")

    lines.extend(
        [
            "",
            "Guvenlik Kurallari:",
            "- Yalnizca belirtilen calisma alani icinde islem yap.",
            "- Mevcut dosyalari gereksiz yere silme veya bozma.",
            "- Gizli anahtar, parola veya token yazma.",
        ]
    )
    return "\n".join(lines)


def detect_changed_files(
    before_checksums: dict[str, str],
    workspace_dir: Path,
) -> list[str]:
    """Çalışma alanı öncesi/sonrası SHA-256 karşılaştırmasıyla değişen veya yeni dosyaları döner."""
    files, after_checksums = snapshot_workspace_files(workspace_dir)
    changed: list[str] = []
    for rel in files:
        if before_checksums.get(rel) != after_checksums.get(rel):
            changed.append(rel)
    return changed
