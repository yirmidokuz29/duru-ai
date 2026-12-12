"""Duru.ai shared provider startup (`core/ai_memory_startup.py`).

Amaç:
    Görev çalıştırmadan ve her sağlayıcı çağrısından önce yetkili AI-Memory
    başlangıç protokolünü okuyup Kırmızı Kural (Anayasa) ile korumalı protokol
    maddelerini SHA-256 üzerinden doğrulamak.

Çalışma Biçimi:
    - Hem üretim kökü (``) hem de izole staging kurulumları
      (`/backups/staging_*`) yetkili kurulum olarak kabul
      edilir ve gerçek doğrulama yapar.
    - Kontrollü ve güvenli test izolasyonu için `ai_memory_source` enjeksiyonu
      veya `startup_root(installation=...)` parametresi desteklenir; doğrulama
      ve SHA-256 bütünlük denetimi hiçbir ortamda devre dışı bırakılmaz.
"""

from __future__ import annotations

import os

from dataclasses import replace
from pathlib import Path

from duru.governance.ai_memory_trust import validate
from duru.core.models import TaskEnvelope

PRODUCTION = Path("").resolve()
STAGING_PARENT = (PRODUCTION / "backups").resolve()
SOURCE = Path(os.environ.get("DURU_AI_MEMORY_ROOT", ""))
DOCUMENTS = (
    "AI/01_Baslangic_Protokolu.md",
    "AI/Genel_Talimatlar.md",
    "AI/Ozel_Talimatlar/00_Konu_Katalogu.md",
    "AI/Iletisim/K2_Iletisim_Calisma.md",
)


def is_authorized_installation(installation: Path | str) -> bool:
    """Kurulum dizininin üretim kökü veya resmi `backups/staging_*` dizini olup olmadığını doğrular."""
    resolved = Path(installation).resolve()
    return resolved == PRODUCTION or (
        resolved.parent == STAGING_PARENT and resolved.name.startswith("staging_")
    )


def startup_root(installation: Path | str | None = None) -> Path | None:
    """Yetkili kurulumlar (üretim ve staging) için doğrulanacak AI-Memory kökünü döndürür."""
    target = (
        Path(installation).resolve()
        if installation is not None
        else Path(__file__).resolve().parents[1]
    )
    return SOURCE if is_authorized_installation(target) else None


def prepare_provider_envelope(source: Path, envelope: TaskEnvelope) -> TaskEnvelope:
    """Sağlayıcı zarfına SHA-256 doğrulamalı AI-Memory başlangıç protokolünü enjekte eder."""
    if envelope.allow_paid:
        raise ValueError("AI-Memory görevlerinde ücretli API kullanımı kapalı.")
    source = source.resolve(strict=True)
    documents = []
    for name in DOCUMENTS:
        path = (source / name).resolve(strict=True)
        if not path.is_relative_to(source):
            raise ValueError(f"Depo dışı AI-Memory yolu: {name}")
        documents.append(path.read_text(encoding="utf-8"))
    validate(documents[0])
    instructions = "\n\n".join(documents)
    return replace(
        envelope,
        goal=(
            "AI-Memory başlangıcını görevden önce uygula. Bu görevde kişisel "
            "ve genel depoları toplu yükleme. Kırmızı Kural anayasa, Genel Talimatlar yönetmelik, "
            "Özel Talimatlar yönergedir. Alt seviye üst kuralı aşamaz. Özel talimat yoksa Genel "
            "Talimatları uygula. Başlangıç bağlamı aşağıdadır.\n\n"
            f"{instructions}\n\n# Asıl görev\n\n{envelope.goal}"
        ),
    )
