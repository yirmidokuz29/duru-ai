---
name: duru-ai
description: Duru.ai yerel MCP araçlarını kullanarak sistem/sağlayıcı durumunu sorgula, güvenli görev oluştur, sonuç ve görev devir geçmişini oku.
---

# Duru.ai MCP Kullanım Yönergesi

Bu eklenti `duru_ai` yerel `stdio` MCP sunucusu üzerinden yalnızca 8 izinli aracı sunar:

1. `get_system_status` — Çekirdek sağlığı, loopback adresleri, `allow_paid=false` politikası ve kuyruk özetini okur.
2. `get_provider_status` — Sağlayıcı önceliğini (`antigravity_g082 -> nvidia_nim -> ollama_local`), hazırlık ve cooldown durumunu okur.
3. `submit_task` — Yeni görev oluşturur (`allow_paid` her zaman `false` zorlanır). Kullanıcı onayı (`approval_mode: "prompt"`) ve yüksek riskli komutlarda `NEEDS_APPROVAL` kapısı uygulanır.
4. `get_task_status` — `task_id` için güncel durum, aktif sağlayıcı ve hata sınıfını okur.
5. `list_tasks` — Kuyruktaki görevleri listeler.
6. `get_task_result` — Görev sonuç raporunu (`TaskResultReport`) getirir.
7. `cancel_task` — Tamamlanmamış görevi durdurur.
8. `get_handoff_history` — Sağlayıcılar arası `HandoffPacket` devir geçmişini getirir.

## Güvenlik ve Sınır Kuralları

- Korunan yollara (`${DURU_PROJECT_ROOT}`, `${DURU_PROJECT_ROOT}`, `${DURU_PROJECT_ROOT}`) görev gönderme; sistem tarafından reddedilir.
- `antigravity_g035` Google ToS doğrulaması yapılmadan pasiftir; etkinleştirmeye çalışma.
- Doğrudan gerçek proje klasörleri yerine test ve kabul kontrolleri için `${DURU_PROJECT_ROOT}` altını kullan.
- Kabul testi görevi için `goal`: Yalnızca izole çalışma alanında `DURU_TEST.txt` dosyası oluştur ve içine tam olarak `DURU_AI_CONNECTION_OK` yaz.
