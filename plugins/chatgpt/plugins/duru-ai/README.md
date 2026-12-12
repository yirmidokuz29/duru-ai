# Duru.ai — ChatGPT Desktop / Codex Kişisel Yerel Eklenti Paketi

Bu paket, **ChatGPT Desktop (`OpenAI.ChatGPT` / `OpenAI.Codex 26.1120.6357.0`)** ve **Codex CLI (`0.172.0`)** için Duru.ai yerel MCP (`stdio`) bağlantısını sağlar.

## İçerik

- `plugin.json`: Unified OpenAI Agent Plugin kök manifesti (`extensions.com.openai` + `requires_local_executor: true`)
- `.codex-plugin/plugin.json`: Kurulu `OpenAI.Codex` masaüstü ve CLI uyumlu manifest
- `mcp.json` ve `.mcp.json`: `duru_ai` `stdio` MCP tanımı (`submit_task` ve `cancel_task` için `approval_mode: "prompt"`)
- `skills/duru-ai/SKILL.md`: 8 Duru.ai MCP aracı ve güvenlik sınırları yönergesi

## Kurulum (Mevcut Hesap Ayarlarına Otomatik Müdahale Olmadan)

1. Önce Duru.ai çalışma zamanını başlatın (`${DURU_PROJECT_ROOT}`):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File ${DURU_PROJECT_ROOT}
   ```
2. **Yerel Marketplace ekleme (Codex CLI / ChatGPT Desktop Yerel Eklenti Dizini):**
   ```powershell
   & "$env:LOCALAPPDATA\Programs\OpenAI\Codex\bin\codex.exe" plugin marketplace add ${DURU_PROJECT_ROOT}
   & "$env:LOCALAPPDATA\Programs\OpenAI\Codex\bin\codex.exe" plugin add duru-ai@duru-local-marketplace
   ```
3. **ChatGPT Desktop arayüzünde:**
   - Uygulamayı açın ve **Plugins** bölümüne gidin (veya ZIP paketi olarak `chatgpt_plugin\duru-ai-desktop-plugin.zip` dosyasını seçin).
   - Yerel **Duru.ai** eklentisini yükleyip etkinleştirin.
   - İlk `submit_task` veya `cancel_task` çağrısında ChatGPT Desktop'un gösterdiği onay penceresini gözden geçirip onaylayın.
