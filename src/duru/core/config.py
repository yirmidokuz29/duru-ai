"""Yapılandırma yükleyici ve politika doğrulayıcı.

Amaç:
    Sağlayıcı öncelik sırası, yeniden deneme/bekleme parametreleri,
    loopback dashboard kısıtı ve korunan yolları `config/providers.toml`
    dosyasından okumak.

Çalışma Biçimi:
    Python 3.14 standart `tomllib` modülünü kullanır; `127.0.0.1`/`::1`/`localhost`
    dışındaki dashboard hostlarını reddeder ve `tos_verified=False` sağlayıcıların
    otomatik seçilmesini engeller.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from duru.core.errors import ConfigValidationError

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

# Faz 5.3 Sağlayıcı Politikası:
# Tek geçerli görev zinciri: antigravity_g082 -> nvidia_nim -> ollama_local
# - antigravity_g035 tamamen kaldırılmıştır.
# - codex_plus görev zincirinde bulunmaz, otomatik devir almaz ve sağlık kontrolüne dahil edilmez.
#
# Görev Limitleri (Faz 5.3 Analizi):
# - G082 (max_retries=1): en çok 2 yürütme denemesi (timeout/geçici bağlantı hatasında 1 retry; QUOTA_ERROR anında devreder).
# - NVIDIA NIM (max_retries=2): en çok 3 yürütme denemesi (iç HTTP/model fallback mekanizması tek adaptör çağrısı içinde çalışır).
# - Ollama (max_retries=1): en çok 2 yürütme denemesi (yerel çalışma zamanı, ağ gecikmesiz).
# Toplam en kötü durum zincir bütçesi = 2 + 3 + 2 = 7 deneme ve 2 devir (kurtarma payıyla max_handoffs=3..4).
# `max_total_attempts_per_task` doğrudan 8 yapılmamış; güvenlik tavanı MAX_SAFE_TOTAL_ATTEMPTS_PER_TASK = 7 olarak belirlenmiştir.
ALLOWED_TASK_CHAIN_PROVIDERS = ("antigravity_g082", "nvidia_nim", "ollama_local")
REMOVED_PROVIDER_IDS = frozenset({"antigravity_g035"})
EXCLUDED_CHAIN_PROVIDER_IDS = frozenset({"codex_plus"})
DEFAULT_MAX_TOTAL_ATTEMPTS_PER_TASK = 7
MAX_SAFE_TOTAL_ATTEMPTS_PER_TASK = 7
DEFAULT_MAX_HANDOFFS_PER_TASK = 3


NVIDIA_CODING_MODELS = (
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "nvidia/nemotron-3-ultra-550b-a55b",
    "mistralai/mistral-large-4-1t-a52b",
)


@dataclass(frozen=True, slots=True)
class ProviderConfigEntry:
    """Tek bir yapay zekâ sağlayıcısının yapılandırma kaydı."""

    id: str
    display_name: str
    priority: int
    enabled: bool = True
    manual_only: bool = False
    tos_verified: bool = True
    cost_tier: Literal["subscription", "free_tier", "paid_api"] = "free_tier"
    max_retries: int = 1
    backoff_seconds: float = 1.0
    cooldown_seconds: int = 300
    rpm_limit: int | None = None
    model: str | None = None
    fallback_models: tuple[str, ...] = field(default_factory=tuple)
    base_url: str | None = None
    timeout_seconds: int = 300
    expected_account_label: str | None = None
    api_key_env: str | None = None
    http_max_retries: int = 2
    max_tool_rounds: int = 10
    max_tokens: int = 4096

    def is_auto_eligible(self, *, allow_paid: bool) -> bool:
        """Sağlayıcının otomatik yönlendirme için uygun olup olmadığını döndürür."""
        if self.id in REMOVED_PROVIDER_IDS or self.id in EXCLUDED_CHAIN_PROVIDER_IDS:
            return False
        if self.id not in ALLOWED_TASK_CHAIN_PROVIDERS:
            return False
        if not self.enabled:
            return False
        if self.manual_only:
            return False
        if not self.tos_verified:
            return False
        if self.cost_tier == "paid_api" and not allow_paid:
            return False
        return True


@dataclass(frozen=True, slots=True)
class SystemConfig:
    """Duru.ai sistem ve sağlayıcı yapılandırmasının tamamı."""

    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8765
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8766
    allow_paid: bool = False
    auth_error_policy: str = "safe_halt"
    max_total_attempts_per_task: int = DEFAULT_MAX_TOTAL_ATTEMPTS_PER_TASK
    max_handoffs_per_task: int = DEFAULT_MAX_HANDOFFS_PER_TASK
    lease_ttl_seconds: int = 120
    protected_paths: tuple[str, ...] = field(default_factory=tuple)
    providers: tuple[ProviderConfigEntry, ...] = field(default_factory=tuple)

    def ordered_providers(self) -> list[ProviderConfigEntry]:
        """Görev zincirine dahil sağlayıcıları yapılandırmadaki `priority` değerine göre sıralı döndürür."""
        return sorted(
            (
                p
                for p in self.providers
                if p.id not in REMOVED_PROVIDER_IDS and p.id not in EXCLUDED_CHAIN_PROVIDER_IDS
            ),
            key=lambda p: (p.priority, p.id),
        )

    def get_provider(self, provider_id: str) -> ProviderConfigEntry | None:
        """Kimliğe göre sağlayıcı yapılandırmasını döndürür."""
        for item in self.providers:
            if item.id == provider_id:
                return item
        return None


def load_config(config_path: Path) -> SystemConfig:
    """TOML yapılandırmasını okur, doğrular ve `SystemConfig` döndürür."""
    if not config_path.is_file():
        raise ConfigValidationError(f"Yapılandırma dosyası bulunamadı: {config_path}")

    raw = tomllib.loads(config_path.read_text(encoding="utf-8-sig"))
    sys_raw = raw.get("system") or {}
    host = str(sys_raw.get("dashboard_host", "127.0.0.1")).strip().lower()
    if host not in _LOOPBACK_HOSTS:
        raise ConfigValidationError(
            f"Dashboard yalnızca loopback üzerinde çalışabilir; geçersiz host: {host!r}"
        )

    port = int(sys_raw.get("dashboard_port", 8765))
    if not (1 <= port <= 65535):
        raise ConfigValidationError(f"Geçersiz dashboard_port: {port}")

    mcp_host = str(sys_raw.get("mcp_host", "127.0.0.1")).strip().lower()
    if mcp_host not in _LOOPBACK_HOSTS:
        raise ConfigValidationError(
            f"MCP sunucusu yalnızca loopback üzerinde çalışabilir; geçersiz host: {mcp_host!r}"
        )
    mcp_port = int(sys_raw.get("mcp_port", 8766))
    if not (1 <= mcp_port <= 65535):
        raise ConfigValidationError(f"Geçersiz mcp_port: {mcp_port}")

    max_attempts = int(
        sys_raw.get("max_total_attempts_per_task", DEFAULT_MAX_TOTAL_ATTEMPTS_PER_TASK)
    )
    max_handoffs = int(
        sys_raw.get("max_handoffs_per_task", DEFAULT_MAX_HANDOFFS_PER_TASK)
    )
    lease_ttl = int(sys_raw.get("lease_ttl_seconds", 120))
    if max_attempts < 1 or max_handoffs < 0 or lease_ttl < 1:
        raise ConfigValidationError("Yeniden deneme / devir / lease sınırları pozitif olmalıdır.")
    if max_attempts > MAX_SAFE_TOTAL_ATTEMPTS_PER_TASK:
        raise ConfigValidationError(
            f"max_total_attempts_per_task güvenlik sınırını ({MAX_SAFE_TOTAL_ATTEMPTS_PER_TASK}) aşamaz: {max_attempts}"
        )
    allow_paid_val = bool(sys_raw.get("allow_paid", False))
    if allow_paid_val:
        raise ConfigValidationError("Güvenlik politikası gereği allow_paid=false korunmalıdır.")

    providers_raw = raw.get("providers") or []
    entries: list[ProviderConfigEntry] = []
    seen_ids: set[str] = set()
    for entry in providers_raw:
        pid = str(entry.get("id", "")).strip()
        if not pid:
            raise ConfigValidationError("Her sağlayıcının boş olmayan bir 'id' alanı olmalıdır.")
        if pid in seen_ids:
            raise ConfigValidationError(f"Yinelenen sağlayıcı kimliği: {pid}")
        seen_ids.add(pid)

        if pid in REMOVED_PROVIDER_IDS or pid in EXCLUDED_CHAIN_PROVIDER_IDS:
            # G035 tamamen kaldırılmıştır; Codex görev zincirinde ve sağlık kontrollerinde yer almaz.
            continue

        enabled = bool(entry.get("enabled", True))
        manual_only = bool(entry.get("manual_only", False))
        tos_verified = bool(entry.get("tos_verified", True))
        if enabled and not tos_verified and not manual_only:
            raise ConfigValidationError(
                f"ToS doğrulaması olmayan '{pid}' sağlayıcısı otomatik kullanım için etkinleştirilemez."
            )

        cost_tier = str(entry.get("cost_tier", "free_tier"))
        if cost_tier not in ("subscription", "free_tier", "paid_api"):
            raise ConfigValidationError(f"Geçersiz cost_tier ({pid}): {cost_tier!r}")

        entries.append(
            ProviderConfigEntry(
                id=pid,
                display_name=str(entry.get("display_name", pid)),
                priority=int(entry.get("priority", 999)),
                enabled=enabled,
                manual_only=manual_only,
                tos_verified=tos_verified,
                cost_tier=cost_tier,  # type: ignore[arg-type]
                max_retries=max(0, int(entry.get("max_retries", 1))),
                backoff_seconds=max(0.0, float(entry.get("backoff_seconds", 1.0))),
                cooldown_seconds=max(0, int(entry.get("cooldown_seconds", 300))),
                rpm_limit=(
                    int(entry["rpm_limit"]) if entry.get("rpm_limit") is not None else None
                ),
                model=(
                    str(entry.get("model") or "").strip()
                    or (NVIDIA_CODING_MODELS[0] if pid == "nvidia_nim" else None)
                ),
                fallback_models=tuple(
                    str(m).strip()
                    for m in entry.get(
                        "fallback_models", NVIDIA_CODING_MODELS[1:] if pid == "nvidia_nim" else ()
                    )
                    if str(m).strip()
                ),
                base_url=str(entry["base_url"]).strip() if entry.get("base_url") else None,
                timeout_seconds=max(1, int(entry.get("timeout_seconds", 120 if pid == "nvidia_nim" else 300))),
                http_max_retries=max(0, int(entry.get("http_max_retries", 2))),
                max_tool_rounds=max(1, int(entry.get("max_tool_rounds", 10))),
                max_tokens=max(1, int(entry.get("max_tokens", 4096))),
                expected_account_label=(
                    str(entry["expected_account_label"]).strip()
                    if entry.get("expected_account_label")
                    else None
                ),
                api_key_env=(
                    str(entry["api_key_env"]).strip()
                    if entry.get("api_key_env")
                    else None
                ),
            )
        )

    protected_list: list[str] = [
        str(p).strip() for p in sys_raw.get("protected_paths", []) if str(p).strip()
    ]
    # Merge machine-specific protected paths from sibling system.local.toml (gitignored) if present
    local_sys_file = config_path.parent / "system.local.toml"
    if local_sys_file.is_file():
        try:
            local_raw = tomllib.loads(local_sys_file.read_text(encoding="utf-8"))
        except Exception:
            local_raw = {}
        local_paths = local_raw.get("paths") or {}
        local_sec = local_raw.get("security") or {}
        ai_root_local = str(local_paths.get("ai_memory_root", "")).strip()
        if ai_root_local:
            protected_list.append(ai_root_local)
        for group in (
            local_paths.get("ai_memory_sources") or (),
            local_paths.get("protected_paths") or (),
            local_sec.get("protected_paths") or (),
        ):
            for item in group:
                cleaned = str(item).strip()
                if cleaned:
                    protected_list.append(cleaned)
    # Merge portable environment-configured protected paths
    for single_var in ("DURU_AI_MEMORY_ROOT", "DURU_PRODUCTION_ROOT", "DURU_BACKUP_ROOT"):
        val = os.environ.get(single_var, "").strip()
        if val:
            protected_list.append(val)
    for multi_var in ("DURU_AI_MEMORY_SOURCES", "DURU_PROTECTED_PATHS"):
        val = os.environ.get(multi_var, "").strip()
        if val:
            for chunk in val.split(os.pathsep):
                cleaned = chunk.strip()
                if cleaned:
                    protected_list.append(cleaned)
    # Deduplicate preserving order
    protected = tuple(dict.fromkeys(protected_list))
    return SystemConfig(
        dashboard_host=host,
        dashboard_port=port,
        mcp_host=mcp_host,
        mcp_port=mcp_port,
        allow_paid=False,
        auth_error_policy=str(sys_raw.get("auth_error_policy", "safe_halt")),
        max_total_attempts_per_task=max_attempts,
        max_handoffs_per_task=max_handoffs,
        lease_ttl_seconds=lease_ttl,
        protected_paths=protected,
        providers=tuple(entries),
    )


def update_provider_priorities(
    config_path: Path,
    ordered_provider_ids: list[str],
) -> SystemConfig:
    """`providers.toml` içindeki sağlayıcı öncelik sırasını güvenli biçimde günceller.

    Yalnızca `priority` numaralarını günceller; `enabled`, `manual_only`,
    `tos_verified` veya `cost_tier` değerlerini kesinlikle değiştirmez.
    """
    current = load_config(config_path)
    existing_ids = {p.id for p in current.ordered_providers()}
    cleaned_order = [str(pid).strip() for pid in ordered_provider_ids if str(pid).strip()]
    if not cleaned_order or len(set(cleaned_order)) != len(cleaned_order):
        raise ConfigValidationError("Sağlayıcı öncelik listesi boş veya yinelenen kimlik içeremez.")
    forbidden_requested = sorted(
        set(cleaned_order) & (REMOVED_PROVIDER_IDS | EXCLUDED_CHAIN_PROVIDER_IDS)
    )
    if forbidden_requested:
        raise ConfigValidationError(
            f"Görev zinciri dışındaki veya kaldırılmış sağlayıcılar sıralamaya dahil edilemez: {forbidden_requested}"
        )
    if set(cleaned_order) != existing_ids:
        unknown = sorted(set(cleaned_order) - existing_ids)
        missing = sorted(existing_ids - set(cleaned_order))
        raise ConfigValidationError(
            f"Sağlayıcı öncelik listesi mevcut sağlayıcılarla eşleşmiyor (bilinmeyen={unknown}, eksik={missing})."
        )

    priority_map = {pid: idx + 1 for idx, pid in enumerate(cleaned_order)}
    raw_lines = config_path.read_text(encoding="utf-8").splitlines()
    out_lines: list[str] = []
    in_provider_block = False
    block_lines: list[str] = []

    def _flush_provider_block(lines: list[str]) -> list[str]:
        block_id: str | None = None
        for ln in lines:
            stripped = ln.strip()
            if stripped.startswith("id ="):
                _, _, rhs = stripped.partition("=")
                block_id = rhs.strip().strip('"').strip("'")
                break
        if block_id is None or block_id not in priority_map:
            return lines
        new_prio = priority_map[block_id]
        updated: list[str] = []
        replaced = False
        for ln in lines:
            if ln.strip().startswith("priority ="):
                updated.append(f"priority = {new_prio}")
                replaced = True
            else:
                updated.append(ln)
        if not replaced:
            updated.append(f"priority = {new_prio}")
        return updated

    for line in raw_lines:
        if line.strip() == "[[providers]]":
            if in_provider_block:
                out_lines.extend(_flush_provider_block(block_lines))
                block_lines = []
            in_provider_block = True
            block_lines.append(line)
        elif in_provider_block:
            if line.strip().startswith("[") and line.strip() != "[[providers]]":
                out_lines.extend(_flush_provider_block(block_lines))
                block_lines = []
                in_provider_block = False
                out_lines.append(line)
            else:
                block_lines.append(line)
        else:
            out_lines.append(line)
    if in_provider_block:
        out_lines.extend(_flush_provider_block(block_lines))

    config_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    return load_config(config_path)
