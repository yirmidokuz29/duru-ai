<p align="center">
  <img src="docs/assets/logo.png" alt="Duru.ai Logosu" width="200" />
</p>

# Duru.ai

> **Yerel-öncelikli, sağlayıcıdan bağımsız, fail-closed güvenlikli ve sıfır harici Python bağımlılıklı yapay zekâ görev orkestratörü.**

[![Lisans: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Sıfır Bağımlılık](https://img.shields.io/badge/Runtime%20Dependencies-0%20(Stdlib%20Only)-2ea44f.svg)](pyproject.toml)
[![CI Regresyon](https://github.com/yirmidokuz29/duru-ai/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)

**Diller:** [English (README.md)](README.md) | Türkçe

---

## Genel Bakış

**Duru.ai**, yazılım geliştirme ve otomasyon görevlerini yapılandırılabilir öncelik sırasına göre birden fazla yapay zekâ sağlayıcısı arasında yöneten; kota dolumu, zaman aşımı veya hata durumlarında durumu, kanıtları ve güvenlik sınırlarını kaybetmeden **SHA-256 doğrulamalı kontrol noktası ve devir paketleriyle (`HandoffPacket`)** işi bir sonraki sağlayıcıya aktaran yerel-öncelikli bir görev orkestratörüdür.

**Sıfır harici Python bağımlılığı** (`dependencies = []`, yalnızca Python `3.11+` standart kütüphanesi) ile temiz oda (clean-room) mimarisi üzerine kurulan Duru.ai, güvenlik sınırlarını istem (prompt) düzeyinde değil doğrudan kod katmanında zorlar:

- **Sıfır Harici Çalışma Zamanı Bağımlılığı:** `src/duru/` altında **9 katmanlı paket** ve toplam **67 Python modülü**.
- **Katı Katmanlı Mimari Bütünlüğü:** `duru.core` içinde **0** iç paket bağımlılığı ve paketler arası **0** döngüsel bağımlılık (AST doğrulamalı).
- **Fail-Closed Güvenlik Sınırları:** Yalnızca `127.0.0.1` loopback MCP ve Dashboard sunucuları, `allow_paid = false` politikası, merkezi `WorkspaceToolGateway` en az yetki denetimi, iki katmanlı çalışma alanı yol/symlink/NTFS-junction koruması, SHA-256 salt-okunur AI-Memory bütünlük doğrulaması ve HMAC/DPAPI mühürlü insan onayı.
- **Çok Katmanlı İzole Bellek ve Zekâ Katmanı:** Çalışma alanı izoleli `WorkingMemory`, `ProjectMemory`, `EpisodicMemory`, `KnowledgeStore`, salt-okunur `AiMemoryReader`, görev sınıflandırma, bütçe sınırlı bağlam derleme, uyarlanabilir yürütme planlama ve bağımsız kanıt değerlendirme.

---

## 9 Modüllü Katmanlı Mimari (`src/duru/`)

```mermaid
flowchart TD
    OP["duru.operations (Composition Root, Runtime, Kota, Devre Kesici)"]
    INTF["duru.interfaces (MCP Sunucusu stdio/HTTP + Yerel Dashboard)"]
    EXEC["duru.execution (Orkestratör, TaskPlan, Verifier, WorkspaceToolGateway)"]
    INTEL["duru.intelligence (Sınıflandırıcı, Bağlam, Strateji, Değerlendirici, Skill)"]
    PROV["duru.providers (Kayıt Defteri, NVIDIA NIM, Ollama Local, CLI & Yer Tutucular)"]
    DATA["duru.data (SQLite TaskStore, Working/Project/Episodic/Knowledge Bellek, Handoff)"]
    INTEG["duru.integrations (Gelecek Platform Köprüleri — ör. Grok Build Yer Tutucusu)"]
    GOV["duru.governance (Audit, PathGuard, Redaction, AI-Memory Trust, Skill Gate/Onay)"]
    CORE["duru.core (Değişmez Modeller, Config, Bütçe, Hatalar, Protokoller, Yollar)"]

    OP --> INTF & EXEC & INTEL & PROV & DATA & GOV & CORE
    INTF --> EXEC & PROV & GOV & CORE
    EXEC --> INTEL & PROV & DATA & GOV & CORE
    INTEL --> DATA & GOV & CORE
    PROV --> DATA & GOV & CORE
    DATA --> GOV & CORE
    INTEG --> CORE
    GOV --> CORE
```

| # | Paket | Modül | Doğrulanmış Sorumluluklar |
|---:|---|---:|---|
| 1 | `duru.core` | 8 | Değişmez veri modelleri (`TaskEnvelope`, `HandoffPacket`, `DuruPaths`, `SkillManifest`), yapılandırma doğrulaması, iş parçacığı güvenli deneme bütçeleri, hata sınıflandırması ve çalışma zamanı protokol sözleşmeleri. Diğer `duru.*` paketlerine bağımlılığı yoktur. |
| 2 | `duru.data` | 10 | SQLite WAL `TaskStore`, çalışma alanı izoleli `WorkingMemory`, `ProjectMemory`, `EpisodicMemory`, `KnowledgeStore`, salt-okunur `AiMemoryReader`, SHA-256 `HandoffPacket` deposu ve `WorkspaceLockManager`. |
| 3 | `duru.execution` | 8 | `TaskOrchestrator` (checkpoint & handoff), çok adımlı `TaskPlan`, merkezi `WorkspaceToolGateway`, `ToolRegistry`, `ToolPermissionEnforcer`, `ControlledWorkspaceToolExecutor`, `VerificationRunner`, gelen kutusu ve yönetilen alt süreç yürütücüsü. |
| 4 | `duru.governance` | 7 | `path_guard` (dizin kaçışı/symlink/NTFS-junction/korunan yol engeli), `ai_memory_trust` (SHA-256 bütünlük), `redaction` (gizli bilgi maskeleme), `audit` (yapılandırılmış JSONL), `skill_security_gate` ve `skill_approval` (HMAC + Windows DPAPI). |
| 5 | `duru.integrations` | 2 | Dış platform entegrasyon sınırı — şu anda yalnızca pasif `grok_build` gelecek yer tutucusunu içerir (`enabled=false`, `allow_paid=false`). |
| 6 | `duru.intelligence` | 10 | `TaskClassifier`, `ContextAssembler`, `StrategySelector`, `ResultEvaluator` (bağımsız kanıt doğrulaması), `SkillPackage`, `SkillRegistry`, `SkillLoader`, istem oluşturucu ve AI-Memory başlangıç bağlamı. |
| 7 | `duru.interfaces` | 7 | **MCP Sunucusu** (`stdio` UTF-8 + `127.0.0.1:8766` HTTP, JSON-RPC 2.0, 8 araç, Bearer yetkisi) ve **Yerel Dashboard** (`127.0.0.1:8765`, CSRF/Origin/Host koruması, fail-closed `RuntimeMode.STAGING`, PIN oturumlu görev onayı). |
| 8 | `duru.operations` | 5 | Composition Root (`DuruRuntime`), `CircuitBreaker`, `QuotaTracker` ve `RateLimiter`. |
| 9 | `duru.providers` | 9 | `ProviderRegistry` ve adaptörler: `nvidia_nim`, `ollama_local`, fail-closed `antigravity_cli`, `mock_providers` ve devre dışı gelecek yer tutucuları (`xai_grok`). |

*(Ek olarak `src/duru/__init__.py` — toplam 67 Python modülü.)*

---

## Sağlayıcı Bağımsızlığı ve Mevcut Zincir

Sağlayıcı önceliği çekirdek kodda sabit değildir; [`config/providers.toml`](config/providers.toml) üzerinden yapılandırılır. Görev başına varsayılan sınırlar **`max_total_attempts_per_task = 7`**, **`max_handoffs_per_task = 3`** ve **`lease_ttl_seconds = 120`** olarak korunur.

| Öncelik | Sağlayıcı Kimliği | Katman | Mevcut Durum |
|---:|---|---|---|
| 1 | `antigravity_g082` | `subscription` | Yapılandırmada 1. sırada yer alır; işletim sistemi düzeyinde süreç/dosya izolasyonu (Faz 3.5+) uygulanana kadar varsayılan olarak **fail-closed (`POLICY_BLOCK`)** kısıtlıdır. |
| 2 | `nvidia_nim` | `free_tier` | **Aktif** — OpenAI uyumlu NIM uç noktası (`nvidia/nemotron-3.5-lightning-30b-a3b` + yedek modeller, 30 RPM hız sınırı, `WorkspaceToolGateway` üzerinden yürütme). |
| 3 | `ollama_local` | `free_tier` | **Aktif** — Yerel loopback uç noktası (`http://127.0.0.1:11434`, `qwen3:4b-instruct-2507-q4_K_M`, `WorkspaceToolGateway` üzerinden yürütme). |
| 4 | `xai_grok` | `paid_api` | **Devre Dışı Yer Tutucu (Gelecek Hedefi)** — `enabled = false`, `manual_only = true`, `tos_verified = false`, `allow_paid = false`. Aktif zincirde çağrılmaz. |

---

## Gelecek Hedefi: xAI / Grok ve Grok for Builders Entegrasyonu

> **Şeffaf Durum Bildirimi:** **xAI / Grok entegrasyonu henüz aktif değildir.**

Duru.ai, açık kaynak yayınına ve gelecekteki **Grok for Builders** başvurusuna hazırlanmaktadır. Bugün itibarıyla `src/duru/providers/xai_grok.py` ve `src/duru/integrations/grok_build.py` modülleri yalnızca **devre dışı, politika kapılı mimari yer tutucular** (`enabled = false`, `allow_paid = false`) olarak bulunur ve hiçbir canlı ağ veya ücretli API çağrısı yapmaz.

Gelecek fazda (yalnızca program onayı, ToS doğrulaması, açık kullanıcı tercihi ve katı bütçe/kota sınırları sağlandığında) hedeflenenler:
- `XaiGrokAdapter` adaptörünün mevcut `ProviderAdapter` sözleşmesi ve `WorkspaceToolGateway` en az yetki sınırları altında etkinleştirilmesi.
- `GrokBuildIntegration` köprüsünün tüm kullanıcılar için varsayılan `allow_paid = false` güvenliğini koruyarak isteğe bağlı orkestrasyon bileşeni olarak eklenmesi.

Ayrıntılı faz planı için [`ROADMAP.md`](ROADMAP.md) dosyasına bakın.

---

## Güvenlik ve Gizlilik İlkeleri

- **Katı `allow_paid = false` Politikası:** `allow_paid = true` yapılandırması veya ücretli yer tutucu çağrısı çekirdek doğrulayıcı tarafından engellenir (`ConfigValidationError` / `DuruError`).
- **Aşılamaz Merkezi Araç Geçidi:** Aktif sağlayıcıların tüm çalışma alanı araç çağrıları `WorkspaceToolGateway -> ToolRegistry -> ToolPermissionEnforcer -> ControlledWorkspaceToolExecutor` zincirinden geçer; varsayılan yetki `READ_ONLY`, tek kullanımlık `auth_id` belirteci ve anında Skill iptali uygulanır.
- **İki Katmanlı Yol ve Symlink Koruması:** Hem yetki denetleyicisi hem yürütücü `../` dizin kaçışını, symlink'leri, Windows NTFS junction/reparse point bağlantılarını ve korunan yollar/DPAPI anahtar konumlarını engeller.
- **Fail-Closed Çalışma Zamanı ve PIN Doğrulamalı Onay:** `DuruRuntime` ve `DashboardServer` varsayılan `RuntimeMode.STAGING` modunda başlar. `POST /api/tasks/<task_id>/approve` çağrısı için loopback erişimi, geçerli `Origin`, CSRF belirteci, doğrulanmış yerel PIN oturumu, göreve bağlı `expected_task_id` ve açık `confirm_workspace_write = true` gerekir.
- **AI-Memory V2 SHA-256 Bütünlük Koruması:** Harici AI-Memory depoları yalnızca salt-okunur erişilir ve her çağrı öncesinde SHA-256 ile doğrulanır; tahrifat durumunda `POLICY_BLOCK` / `FAILED_POLICY` ile güvenli duruş gerçekleşir.
- **Sıfır Gizli Bilgi Hijyeni:** Runtime SQLite veritabanları, loglar, `.env` dosyaları, tokenlar, PIN depoları, DPAPI anahtarları, yerel yapılandırma geçersiz kılmaları (`config/system.local.toml`), yedekler ve kişisel `AI-Memory` içerikleri [`.gitignore`](.gitignore) ile dışlanır ve `duru.governance.redaction` ile maskelenir.

Ayrıntılar ve gizli güvenlik açığı bildirimi için [`SECURITY.md`](SECURITY.md) dosyasına bakın.

---

## Hızlı Başlangıç

### Gereksinimler
- **Python `3.11+`** (`pip install` gerekmez — sıfır harici çalışma zamanı bağımlılığı)
- İsteğe bağlı yerel sağlayıcı: `http://127.0.0.1:11434` üzerinde çalışan [Ollama](https://ollama.com/) (`qwen3:4b-instruct-2507-q4_K_M`)
- İsteğe bağlı ücretsiz bulut sağlayıcı: Ortam değişkeni üzerinden `NVIDIA_NIM_API_KEY` (asla dosyalara yazılmaz)

### Yapılandırma
Şablon yapılandırmalar `config/system.toml` ve `config/providers.toml` içindedir. Makineye özel ayarları `config/system.local.toml` (gitignored) veya ortam değişkenleriyle (`DURU_PROJECT_ROOT`, `DURU_AI_MEMORY_ROOT`) tanımlayın.

### Tam Regresyon Test Paketini Çalıştırma

**Windows (PowerShell):**
```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
python -m unittest discover -s tests -t . -v
```

**Linux / macOS (Bash):**
```bash
PYTHONPATH="$PWD/src:$PWD" python3 -m unittest discover -s tests -t . -v
```

### MCP Sunucusunu `stdio` Modunda Başlatma
```powershell
$env:PYTHONPATH = "$PWD\src"
python -c "import duru.operations, runpy; runpy.run_module('duru.interfaces.mcp', run_name='__main__')" --root "$PWD" --stdio
```

---

## Doğrulanmış Test ve Denetim Sonuçları

Staging ortamında güncel tam regresyon doğrulaması (`2026-12-12`, Windows üzerinde Python 3.14 + yerel Ollama `qwen3:4b-instruct-2507-q4_K_M`):

| Doğrulama Paketi | Kapsam | Sonuç |
|---|---|---|
| **Tam Staging Regresyon Paketi** | 40 test modülü (`tests/test_*.py`), Faz 2–5.3 ve Master Architecture Faz 3.1–3.4.6.2 | **422 / 422 PASSED** (`0 FAILED`, `0 ERROR`, `0 SKIPPED`) |
| **Çevrimdışı CI Regresyon Paketi** | GitHub Actions iş akışı (`.github/workflows/ci.yml`, canlı yerel Ollama servisi gerektiren tek test hariç) | **421 / 421 PASSED** (`0 FAILED`) |
| **Statik Mimari ve Bağımlılık Denetimi** | `src/duru/` altındaki 67 modülün AST incelemesi | **0** harici kütüphane, **0** `duru.core` iç bağımlılığı, **0** döngüsel bağımlılık |
| **Politika Değişmezleri Denetimi** | `config/providers.toml`, `config/system.toml`, `XaiGrokAdapter`, `GrokBuildIntegration` | `allow_paid = false` zorunlu; `xai_grok` ve `grok_build` devre dışı |

---

## Geliştirme Durumu

Herkese açık depodaki mevcut kaynak kod, özel staging çalışmalarından ayrı tutulur. Yayın sınırları, staging ilerlemesi ve sağlayıcı/güvenlik durumu için [Geliştirme Durumu](docs/DEVELOPMENT_STATUS.md) sayfasına bakın. Bu README'deki test sayıları yalnızca bu depoda yayımlanmış kaynak kodu ifade eder.

## Dokümantasyon ve Topluluk

- [İngilizce README (`README.md`)](README.md)
- [Geliştirme Yol Haritası (`ROADMAP.md`)](ROADMAP.md)
- [Değişiklik Günlüğü (`CHANGELOG.md`)](CHANGELOG.md)
- [Katkı Rehberi (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Güvenlik Politikası (`SECURITY.md`)](SECURITY.md)
- [Yapay Zekâ Ajan Kuralları (`AGENTS.md`)](AGENTS.md)
- [Davranış Kuralları (`CODE_OF_CONDUCT.md`)](CODE_OF_CONDUCT.md)

## Lisans

Duru.ai **[Apache License, Version 2.0](LICENSE)** altında lisanslanmıştır.
