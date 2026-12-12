"""Kota kanıtı, tazelik ve çelişki değerlendirme modülü (Faz 5.3+).

Amaç:
    Sağlayıcı, yerel hesap profili, kota grubu, kova ve kaynak bazında
    güncel kota kanıtlarını SQLite'ta birbirini ezmeden saklamak; önceki
    ölçümleri ve çelişkili kanıtları denetim geçmişinde (`audit.jsonl`)
    korumak; `agy usage --json` çıktısını salt okunur biçimde ayrıştırmak.

Güvenlik:
    Gerçek hesap e-postası, API anahtarı veya oturum token'ı saklanmaz;
    yalnızca yerel profil kimliği (`account_profile_id`) kullanılır.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from duru.governance.audit import AuditLogger
from duru.governance.redaction import redact_text
from duru.data.task_store import TaskStore

_SAFE_PROFILE_RE = re.compile(r"[^a-z0-9_.-]+")


class EvidenceStatus(StrEnum):
    """Kota kanıtının geçerlilik ve tutarlılık durumu."""

    FRESH = "FRESH"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"
    CONFLICTING = "CONFLICTING"


class EvidenceScope(StrEnum):
    """Hata veya ölçüm kanıtının kapsadığı alan."""

    BUCKET = "bucket"
    QUOTA_GROUP = "quota_group"
    ACCOUNT_PROFILE = "account_profile"
    PROVIDER_ONLY = "provider_only"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class QuotaSnapshot:
    """Tek bir kaynak tarafından bildirilen kota ölçüm kaydı."""

    provider_id: str
    account_profile_id: str
    quota_group: str
    bucket_id: str
    source: str
    window_name: str
    remaining_fraction: float | None
    reset_at: str | None
    evidence_status: EvidenceStatus
    evidence_scope: EvidenceScope
    observed_at: float
    ttl_seconds: int = 300

    def is_fresh(self, now_ts: float) -> bool:
        return (now_ts - self.observed_at) <= float(self.ttl_seconds)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "account_profile_id": self.account_profile_id,
            "quota_group": self.quota_group,
            "bucket_id": self.bucket_id,
            "source": self.source,
            "window_name": self.window_name,
            "remaining_fraction": self.remaining_fraction,
            "reset_at": self.reset_at,
            "evidence_status": self.evidence_status.value,
            "evidence_scope": self.evidence_scope.value,
            "observed_at": self.observed_at,
            "ttl_seconds": self.ttl_seconds,
        }


@dataclass(frozen=True, slots=True)
class EffectiveQuotaState:
    """Bir kota kovası için tüm kaynakların birleştirilmiş değerlendirmesi."""

    provider_id: str
    account_profile_id: str
    quota_group: str
    bucket_id: str
    status: EvidenceStatus
    effective_remaining_fraction: float | None
    snapshots: tuple[QuotaSnapshot, ...]
    conflicting_sources: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "account_profile_id": self.account_profile_id,
            "quota_group": self.quota_group,
            "bucket_id": self.bucket_id,
            "status": self.status.value,
            "effective_remaining_fraction": self.effective_remaining_fraction,
            "conflicting_sources": list(self.conflicting_sources),
            "snapshots": [s.to_dict() for s in self.snapshots],
        }


def sanitize_account_profile_id(raw: str | None) -> str:
    """Hesap profil kimliğini yerel, gizli bilgi içermeyen bir tanımlayıcıya normalize eder."""
    text = (raw or "").strip().lower()
    if not text or "@" in text or "bearer " in text or "sk-" in text or "nvapi-" in text:
        return "default"
    cleaned = _SAFE_PROFILE_RE.sub("_", text).strip("_")
    return cleaned[:48] or "default"


def parse_agy_usage_json(
    stdout: str,
    *,
    provider_id: str = "antigravity_g082",
    account_profile_id: str = "g082_pro",
    observed_at: float,
    ttl_seconds: int = 300,
) -> list[QuotaSnapshot]:
    """`agy usage --json` çıktısını `QuotaSnapshot` listesine dönüştürür."""
    if not stdout or not stdout.strip():
        return []
    try:
        payload = json.loads(stdout.strip())
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict) or str(payload.get("status") or "").upper() != "SUCCESS":
        return []
    cmd = payload.get("command")
    if not isinstance(cmd, dict) or cmd.get("name") != "usage":
        return []
    data = cmd.get("data")
    if not isinstance(data, dict):
        return []
    groups = data.get("groups")
    if not isinstance(groups, list):
        return []

    safe_profile = sanitize_account_profile_id(account_profile_id)
    snapshots: list[QuotaSnapshot] = []
    for group in groups:
        if not isinstance(group, dict):
            continue
        group_name = str(group.get("name") or "").strip() or "default"
        buckets = group.get("buckets")
        if not isinstance(buckets, list):
            continue
        for bucket in buckets:
            if not isinstance(bucket, dict):
                continue
            bucket_id = str(bucket.get("id") or "").strip()
            if not bucket_id:
                continue
            window_name = str(bucket.get("window") or "unknown").strip()
            raw_frac = bucket.get("remaining_fraction")
            remaining: float | None = None
            if isinstance(raw_frac, (int, float)):
                remaining = max(0.0, min(1.0, float(raw_frac)))
            reset_raw = bucket.get("reset_time")
            reset_at = str(reset_raw).strip() if reset_raw else None
            snapshots.append(
                QuotaSnapshot(
                    provider_id=provider_id,
                    account_profile_id=safe_profile,
                    quota_group=group_name,
                    bucket_id=bucket_id,
                    source="agy_usage_json",
                    window_name=window_name,
                    remaining_fraction=remaining,
                    reset_at=reset_at,
                    evidence_status=EvidenceStatus.FRESH,
                    evidence_scope=EvidenceScope.BUCKET,
                    observed_at=observed_at,
                    ttl_seconds=ttl_seconds,
                )
            )
    return snapshots


def record_quota_snapshot(
    store: TaskStore,
    snapshot: QuotaSnapshot,
    *,
    audit: AuditLogger | None = None,
    task_id: str | None = None,
) -> EffectiveQuotaState:
    """Güncel snapshot'ı SQLite'a yazar, ölçümü ve olası çelişkiyi denetim geçmişine kaydeder."""
    safe_profile = sanitize_account_profile_id(snapshot.account_profile_id)
    store.upsert_quota_snapshot(
        provider_id=snapshot.provider_id,
        account_profile_id=safe_profile,
        quota_group=snapshot.quota_group,
        bucket_id=snapshot.bucket_id,
        source=snapshot.source,
        window_name=snapshot.window_name,
        remaining_fraction=snapshot.remaining_fraction,
        reset_at=snapshot.reset_at,
        evidence_status=snapshot.evidence_status.value,
        evidence_scope=snapshot.evidence_scope.value,
        observed_at=snapshot.observed_at,
        ttl_seconds=snapshot.ttl_seconds,
    )
    effective = evaluate_quota_state(
        store,
        provider_id=snapshot.provider_id,
        account_profile_id=safe_profile,
        quota_group=snapshot.quota_group,
        bucket_id=snapshot.bucket_id,
        now_ts=snapshot.observed_at,
    )
    if audit is not None:
        audit.log(
            "quota_evidence_recorded",
            task_id=task_id,
            provider_id=snapshot.provider_id,
            details={
                "snapshot": snapshot.to_dict(),
                "effective_status": effective.status.value,
                "conflicting_sources": list(effective.conflicting_sources),
            },
        )
        if effective.status == EvidenceStatus.CONFLICTING:
            audit.log(
                "quota_evidence_conflict",
                task_id=task_id,
                provider_id=snapshot.provider_id,
                details=effective.to_dict(),
            )
    return effective


def record_rate_limit_error_evidence(
    store: TaskStore,
    *,
    provider_id: str,
    account_profile_id: str | None,
    quota_group: str | None,
    bucket_id: str | None,
    observed_at: float,
    reset_at: str | None = None,
    error_message: str = "",
    ttl_seconds: int = 300,
    audit: AuditLogger | None = None,
    task_id: str | None = None,
) -> EffectiveQuotaState:
    """429 / RESOURCE_EXHAUSTED kanıtını kapsamına göre kaydeder; kapsam belirsizse diğer havuzları sıfırlamaz."""
    safe_profile = sanitize_account_profile_id(account_profile_id)
    has_exact_scope = bool(quota_group and bucket_id)

    if has_exact_scope:
        snap = QuotaSnapshot(
            provider_id=provider_id,
            account_profile_id=safe_profile,
            quota_group=str(quota_group),
            bucket_id=str(bucket_id),
            source="error_evidence",
            window_name="unknown",
            remaining_fraction=0.0,
            reset_at=reset_at,
            evidence_status=EvidenceStatus.FRESH,
            evidence_scope=EvidenceScope.BUCKET,
            observed_at=observed_at,
            ttl_seconds=ttl_seconds,
        )
    else:
        snap = QuotaSnapshot(
            provider_id=provider_id,
            account_profile_id=safe_profile,
            quota_group=str(quota_group or "unknown"),
            bucket_id=str(bucket_id or "unknown_scope"),
            source="error_evidence",
            window_name="unknown",
            remaining_fraction=None,
            reset_at=reset_at,
            evidence_status=EvidenceStatus.UNKNOWN,
            evidence_scope=EvidenceScope.UNKNOWN,
            observed_at=observed_at,
            ttl_seconds=ttl_seconds,
        )

    effective = record_quota_snapshot(store, snap, audit=audit, task_id=task_id)
    if audit is not None and error_message:
        audit.log(
            "quota_error_scope_classified",
            task_id=task_id,
            provider_id=provider_id,
            details={
                "account_profile_id": safe_profile,
                "scope": snap.evidence_scope.value,
                "status": effective.status.value,
                "message": redact_text(error_message[:300]),
            },
        )
    return effective


def evaluate_quota_state(
    store: TaskStore,
    *,
    provider_id: str,
    account_profile_id: str,
    quota_group: str,
    bucket_id: str,
    now_ts: float,
) -> EffectiveQuotaState:
    """Aynı kova için tüm kaynakların özgün kanıtlarını koruyarak efektif durumu hesaplar."""
    safe_profile = sanitize_account_profile_id(account_profile_id)
    rows = store.get_quota_snapshots(
        provider_id=provider_id,
        account_profile_id=safe_profile,
        quota_group=quota_group,
        bucket_id=bucket_id,
    )
    snapshots = tuple(
        QuotaSnapshot(
            provider_id=str(r["provider_id"]),
            account_profile_id=str(r["account_profile_id"]),
            quota_group=str(r["quota_group"]),
            bucket_id=str(r["bucket_id"]),
            source=str(r["source"]),
            window_name=str(r["window_name"]),
            remaining_fraction=(
                float(r["remaining_fraction"]) if r["remaining_fraction"] is not None else None
            ),
            reset_at=str(r["reset_at"]) if r["reset_at"] is not None else None,
            evidence_status=EvidenceStatus(str(r["evidence_status"])),
            evidence_scope=EvidenceScope(str(r["evidence_scope"])),
            observed_at=float(r["observed_at"]),
            ttl_seconds=int(r["ttl_seconds"]),
        )
        for r in rows
    )

    if not snapshots:
        return EffectiveQuotaState(
            provider_id=provider_id,
            account_profile_id=safe_profile,
            quota_group=quota_group,
            bucket_id=bucket_id,
            status=EvidenceStatus.UNKNOWN,
            effective_remaining_fraction=None,
            snapshots=(),
        )

    fresh = [s for s in snapshots if s.is_fresh(now_ts)]
    if not fresh:
        return EffectiveQuotaState(
            provider_id=provider_id,
            account_profile_id=safe_profile,
            quota_group=quota_group,
            bucket_id=bucket_id,
            status=EvidenceStatus.STALE,
            effective_remaining_fraction=None,
            snapshots=snapshots,
        )

    if all(
        s.evidence_status == EvidenceStatus.UNKNOWN or s.evidence_scope == EvidenceScope.UNKNOWN
        for s in fresh
    ):
        return EffectiveQuotaState(
            provider_id=provider_id,
            account_profile_id=safe_profile,
            quota_group=quota_group,
            bucket_id=bucket_id,
            status=EvidenceStatus.UNKNOWN,
            effective_remaining_fraction=None,
            snapshots=snapshots,
        )

    # Çelişki kontrolü: bir taze kaynak > 0 kalan kota bildirirken diğeri 0.0 (tükenmiş) bildiriyorsa
    positive_sources = [s.source for s in fresh if s.remaining_fraction is not None and s.remaining_fraction > 0.0]
    exhausted_sources = [s.source for s in fresh if s.remaining_fraction is not None and s.remaining_fraction <= 0.0]
    if positive_sources and exhausted_sources:
        return EffectiveQuotaState(
            provider_id=provider_id,
            account_profile_id=safe_profile,
            quota_group=quota_group,
            bucket_id=bucket_id,
            status=EvidenceStatus.CONFLICTING,
            effective_remaining_fraction=0.0,
            snapshots=snapshots,
            conflicting_sources=tuple(sorted(set(positive_sources + exhausted_sources))),
        )

    known_fractions = [s.remaining_fraction for s in fresh if s.remaining_fraction is not None]
    effective_fraction = min(known_fractions) if known_fractions else None
    return EffectiveQuotaState(
        provider_id=provider_id,
        account_profile_id=safe_profile,
        quota_group=quota_group,
        bucket_id=bucket_id,
        status=EvidenceStatus.FRESH,
        effective_remaining_fraction=effective_fraction,
        snapshots=snapshots,
    )
