"""Run from a trusted checkout. Read candidate Git blobs as data only."""
import hashlib
import re
import subprocess
import sys

EXPECTED_RED = "734bd3e73d7a082b2c0a873844626616c29893bb64aef2421a92d0be09286ee4"
EXPECTED_LEGACY = "087bcfd0aab3b55afc8ffcfb448d095b2d6043e6a53c53f91205ab67ad42d9e9"
LEGACY_IDS = ("AIM-V2-PROTECT", "AIM-V2-CATALOG", "AIM-V2-PERSONAL")


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def red_rule(protocol):
    headings = list(re.finditer(r"^## (.+)$", protocol, re.MULTILINE))
    if len(headings) < 2 or headings[0][1] != "1. Kırmızı Kural (Anayasa)":
        raise ValueError("Kırmızı Kural protokolün ilk maddesi olmalı.")
    return protocol[headings[0].end():headings[1].start()].strip()+"\n"


def validate(protocol):
    headings = list(re.finditer(r"^## (.+)$", protocol, re.MULTILINE))
    identifiers = tuple(heading[1].rsplit("[", 1)[-1].removesuffix("]")
                        for heading in headings[-3:])
    if identifiers != LEGACY_IDS or any(protocol.count(item) != 1 for item in LEGACY_IDS):
        raise ValueError("Korumalı madde kimlikleri veya sırası değişti.")
    tail = re.sub(r"^## \d+\. ", "## ", protocol[headings[-3].start():], flags=re.MULTILINE)
    if digest(red_rule(protocol)) != EXPECTED_RED or digest(tail) != EXPECTED_LEGACY:
        raise ValueError("Güvenilir koruma özetleriyle uyuşmazlık.")


def git_blob(revision, filename):
    output = subprocess.check_output(["git", "show", f"{revision}:{filename}"])
    return output.decode("utf-8").replace("\r\n", "\n")


if __name__ == "__main__":
    revision = sys.argv[1]
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        sys.exit("Tam Git commit kimliği gerekli.")
    validate(git_blob(revision, "AI/01_Baslangic_Protokolu.md"))
    print("Güvenilir Kırmızı Kural ve önceki üç madde doğrulandı.")
