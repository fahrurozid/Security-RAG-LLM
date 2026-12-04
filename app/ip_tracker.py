"""
app/ip_tracker.py - PostgreSQL-backed source IP appearance tracker with 14-day retention.
Tracks repeat appearances across any attack/action without altering Limit's AHP risk score.
"""

from __future__ import annotations

import ipaddress
import random
from typing import Any
from sqlalchemy import text
from app.cache import engine

RETENTION_DAYS = 14
SEVERITY_TIERS = ("low", "medium", "high", "critical")

_TABLE_READY = False


def ensure_ip_tracker_table() -> None:
    global _TABLE_READY
    if _TABLE_READY:
        return
    ddl = text("""
        CREATE TABLE IF NOT EXISTS src_ip_activity (
            src_ip VARCHAR(64) NOT NULL,
            dst_ip VARCHAR(64) NOT NULL,
            pair_hits INTEGER NOT NULL DEFAULT 1,
            last_rule_id VARCHAR(64),
            last_severity VARCHAR(16),
            first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (src_ip, dst_ip)
        );
        CREATE INDEX IF NOT EXISTS idx_src_ip_activity_src ON src_ip_activity (src_ip);
        CREATE INDEX IF NOT EXISTS idx_src_ip_activity_last_seen ON src_ip_activity (last_seen_at);
    """)
    with engine.begin() as conn:
        conn.execute(ddl)
    _TABLE_READY = True


def _is_trackable_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)
    except ValueError:
        return False


def _normalize_base_level(base_level: str | None) -> str:
    lvl = str(base_level or "").strip().lower()
    return lvl if lvl in SEVERITY_TIERS else "low"


def _compute_step(total_src_hits: int, pair_hits: int, distinct_targets: int) -> int:
    # +2 tiers: 5+ total appearances from this IP, 5+ hits on the same target, or 3+ targets
    if total_src_hits >= 5 or pair_hits >= 5 or distinct_targets >= 3:
        return 2
    # +1 tier: 3-4 total appearances from this IP or hitting 2+ distinct targets
    if total_src_hits >= 3 or pair_hits >= 3 or distinct_targets >= 2:
        return 1
    return 0


def _step_severity(base_level: str, step: int) -> str:
    base_idx = SEVERITY_TIERS.index(base_level)
    return SEVERITY_TIERS[min(len(SEVERITY_TIERS) - 1, base_idx + max(0, step))]


def record_and_evaluate_ip(
    src_ip: str,
    dst_ip: str,
    rule_id: str,
    base_risk_level: str | None,
) -> dict[str, Any]:
    """
    Record an appearance of (src_ip, dst_ip) within a 14-day retention window,
    prune rows older than 14 days, and return stepped severity context.
    """
    base_level = _normalize_base_level(base_risk_level)
    clean_src = (src_ip or "").strip()
    clean_dst = (dst_ip or "").strip() or "unknown"

    if not _is_trackable_ip(clean_src):
        return {
            "tracked": False,
            "src_ip": clean_src or "unknown",
            "dst_ip": clean_dst,
            "total_src_hits": 1,
            "pair_hits": 1,
            "distinct_targets": 1,
            "base_severity": base_level,
            "effective_severity": base_level,
            "repeat_step": 0,
        }

    ensure_ip_tracker_table()

    upsert_sql = text("""
        INSERT INTO src_ip_activity (
            src_ip, dst_ip, pair_hits, last_rule_id, last_severity, first_seen_at, last_seen_at
        )
        VALUES (
            :src_ip, :dst_ip, 1, :rule_id, :base_level, NOW(), NOW()
        )
        ON CONFLICT (src_ip, dst_ip)
        DO UPDATE SET
            pair_hits = CASE
                WHEN src_ip_activity.last_seen_at < NOW() - INTERVAL '14 days' THEN 1
                ELSE src_ip_activity.pair_hits + 1
            END,
            first_seen_at = CASE
                WHEN src_ip_activity.last_seen_at < NOW() - INTERVAL '14 days' THEN NOW()
                ELSE src_ip_activity.first_seen_at
            END,
            last_rule_id = EXCLUDED.last_rule_id,
            last_seen_at = NOW()
        RETURNING pair_hits
    """)

    agg_sql = text("""
        SELECT
            COALESCE(SUM(pair_hits), 1) AS total_src_hits,
            COUNT(*) AS distinct_targets
        FROM src_ip_activity
        WHERE src_ip = :src_ip
          AND last_seen_at >= NOW() - INTERVAL '14 days'
    """)

    update_sev_sql = text("""
        UPDATE src_ip_activity
        SET last_severity = :eff_sev
        WHERE src_ip = :src_ip AND dst_ip = :dst_ip
    """)

    prune_sql = text("""
        DELETE FROM src_ip_activity
        WHERE last_seen_at < NOW() - INTERVAL '14 days'
    """)

    with engine.begin() as conn:
        pair_hits = int(
            conn.execute(
                upsert_sql,
                {
                    "src_ip": clean_src,
                    "dst_ip": clean_dst,
                    "rule_id": (rule_id or "")[:64],
                    "base_level": base_level,
                },
            ).scalar_one()
            or 1
        )
        row = conn.execute(agg_sql, {"src_ip": clean_src}).mappings().one()
        total_src_hits = int(row["total_src_hits"] or pair_hits)
        distinct_targets = int(row["distinct_targets"] or 1)

        step = _compute_step(
            total_src_hits=total_src_hits,
            pair_hits=pair_hits,
            distinct_targets=distinct_targets,
        )
        effective_severity = _step_severity(base_level, step)

        conn.execute(
            update_sev_sql,
            {
                "eff_sev": effective_severity,
                "src_ip": clean_src,
                "dst_ip": clean_dst,
            },
        )

        # Periodically prune rows older than 14 days (~5% of writes)
        if random.random() < 0.05:
            conn.execute(prune_sql)

    return {
        "tracked": True,
        "src_ip": clean_src,
        "dst_ip": clean_dst,
        "total_src_hits": total_src_hits,
        "pair_hits": pair_hits,
        "distinct_targets": distinct_targets,
        "base_severity": base_level,
        "effective_severity": effective_severity,
        "repeat_step": step,
    }
