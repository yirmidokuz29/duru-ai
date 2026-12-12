"""Synthetic, non-personal AI-Memory V2 fixture helper for isolated unit tests.

Preserves real SHA-256 integrity validation (`duru.governance.ai_memory_trust`)
without requiring or embedding any personal AI-Memory repository contents.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from unittest.mock import patch

from duru.governance import ai_memory_trust
from duru.intelligence.ai_memory_startup import DOCUMENTS

SYNTHETIC_PROTOCOL_MD = (
    "# Sentetik AI-Memory Başlangıç Protokolü\n\n"
    "## 1. Kırmızı Kural (Anayasa)\n"
    "Test amaçlı sentetik Kırmızı Kural metni. Kişisel veri içermez.\n\n"
    "## 2. Koruma [AIM-V2-PROTECT]\n"
    "Sentetik koruma maddesi.\n\n"
    "## 3. Katalog [AIM-V2-CATALOG]\n"
    "Sentetik katalog maddesi.\n\n"
    "## 4. Kişisel [AIM-V2-PERSONAL]\n"
    "Sentetik kişisel madde (yer tutucu).\n"
)


def stage_synthetic_ai_memory(
    target: Path,
    test_case: unittest.TestCase,
    *,
    documents: tuple[str, ...] = DOCUMENTS,
) -> Path:
    """Writes a synthetic AI-Memory V2 fixture into `target` and patches expected SHA-256 digests."""
    for idx, rel in enumerate(documents):
        dst = target / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        content = (
            SYNTHETIC_PROTOCOL_MD
            if idx == 0
            else f"# Sentetik Belge {idx}\nTest fikstürü (kişisel veri içermez).\n"
        )
        dst.write_text(content, encoding="utf-8")

    headings = list(re.finditer(r"^## (.+)$", SYNTHETIC_PROTOCOL_MD, re.MULTILINE))
    tail = re.sub(
        r"^## \d+\. ",
        "## ",
        SYNTHETIC_PROTOCOL_MD[headings[-3].start() :],
        flags=re.MULTILINE,
    )
    expected_red = ai_memory_trust.digest(ai_memory_trust.red_rule(SYNTHETIC_PROTOCOL_MD))
    expected_legacy = ai_memory_trust.digest(tail)

    p_red = patch.object(ai_memory_trust, "EXPECTED_RED", expected_red)
    p_leg = patch.object(ai_memory_trust, "EXPECTED_LEGACY", expected_legacy)
    p_red.start()
    p_leg.start()
    test_case.addCleanup(p_leg.stop)
    test_case.addCleanup(p_red.stop)
    return target
