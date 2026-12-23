from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import asdict, dataclass
from typing import Any

from app.cache import _as_dict, extract_entities
from app.ip_tracker import record_and_evaluate_ip

logger = logging.getLogger("cyber-rag-triage")

PRIVILEGED_ACCOUNTS = {
    "root",
    "administrator",
    "admin",
    "system",
    "nt authority\\system",
    "local service",
    "network service",
}


@dataclass(frozen=True)
class TriageDecision:
    verdict: str
    reason: str
    policy_name: str | None = None
    policy_signal: str = "no_universal_policy"
    risk_score: float | None = None
    risk_level: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _extract_section(desc: str, header: str) -> str:
    if not desc:
        return ""
    match = re.search(
        rf"^#\s*{re.escape(header)}\s*$\n(.*?)(?=^#\s+|\Z)",
        desc,
        flags=re.DOTALL | re.MULTILINE,
    )
    return match.group(1).strip() if match else ""


def _parse_glpi_section(section_text: str) -> dict[str, Any]:
    if not section_text:
        return {"matched": False, "summary": "not_present"}
    lower = section_text.lower()
    if "tidak ada aset glpi" in lower or "belum tersedia" in lower:
        return {"matched": False, "summary": "no_match"}

    fields: dict[str, str] = {}
    for key, rx in {
        "name": r"-\s*Nama:\s*([^\n]+)",
        "owner": r"-\s*Pemilik:\s*([^\n]+)",
        "contact": r"-\s*Kontak:\s*([^\n]+)",
        "notes": r"-\s*Catatan GLPI:\s*([^\n]+)",
    }.items():
        m = re.search(rx, section_text, flags=re.IGNORECASE)
        if m:
            fields[key] = m.group(1).strip()

    return {
        "matched": bool(fields),
        "name": fields.get("name", ""),
        "owner": fields.get("owner", ""),
        "contact": fields.get("contact", ""),
        "notes": fields.get("notes", ""),
        "summary": "matched" if fields else "present_unstructured",
    }


def _parse_risk_block(risk_text: str) -> dict[str, Any]:
    score: float | None = None
    level: str | None = None
    outcome: str | None = None
    repeat: str | None = None

    if risk_text:
        m_score = re.search(
            r"Skor:\s*([0-9]+(?:\.[0-9]+)?)(?:\s*\(([^)]+)\))?",
            risk_text,
            flags=re.IGNORECASE,
        )
        if m_score:
            score = float(m_score.group(1))
            if m_score.group(2):
                level = m_score.group(2).strip().lower()

        m_outcome = re.search(
            r"\boutcome\s*[:=]?\s*([0-9]+|[a-zA-Z_-]+)", risk_text, flags=re.IGNORECASE
        )
        if m_outcome:
            outcome = m_outcome.group(1).strip()

        m_repeat = re.search(
            r"\bpengulangan\s*[:=]?\s*([0-9]+)", risk_text, flags=re.IGNORECASE
        )
        if m_repeat:
            repeat = m_repeat.group(1).strip()

    return {
        "score": score,
        "level": level or "unknown",
        "outcome": outcome or "unknown",
        "repeat": repeat or "unknown",
    }


def _unescape_text(val: str) -> str:
    return val.replace("\\\\", "\\").replace('\\"', '"').strip()


def _parse_enrichment_ip(event_section: str, label_prefix: str) -> str:
    if not event_section:
        return ""
    m = re.search(
        rf"-\s*{re.escape(label_prefix)}[^\n:]*:\s*([^\n]+)",
        event_section,
        flags=re.IGNORECASE,
    )
    if not m:
        return ""
    val = m.group(1).strip()
    if val.lower() in {"", "tidak tersedia", "tidak tersedia di event", "n/a", "none"}:
        return ""
    try:
        return str(ipaddress.ip_address(val))
    except ValueError:
        return ""


def _classify_ip_scope(ip_str: str) -> str:
    if not ip_str:
        return "not_present"
    cleaned = ip_str.strip()
    if cleaned.lower() in {"tidak tersedia", "tidak tersedia di event", "n/a", "none"}:
        return "not_present"
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.is_private or ip_obj.is_loopback:
            return "internal_private"
        return "external_public"
    except ValueError:
        return "other"


def _extract_universal_action(
    original: dict[str, Any], entities: dict[str, str]
) -> tuple[str, str]:
    """Extract generic process/command or log action without rule/OS hardcoding."""
    data = _as_dict(original.get("data"))
    win_ed = _as_dict(_as_dict(data.get("win")).get("eventdata"))

    actor = str(
        win_ed.get("subjectUserName")
        or win_ed.get("targetUserName")
        or entities.get("dst_user")
        or data.get("dstuser")
        or data.get("srcuser")
        or "n/a"
    ).strip()

    if win_ed:
        parent = _unescape_text(str(win_ed.get("parentProcessName") or ""))
        proc = _unescape_text(
            str(win_ed.get("newProcessName") or win_ed.get("image") or "")
        )
        cmd = _unescape_text(str(win_ed.get("commandLine") or ""))
        parts = []
        if parent:
            parts.append(f"parent={parent}")
        if proc:
            parts.append(f"process={proc}")
        if cmd:
            parts.append(f"commandLine={cmd}")
        action = " | ".join(parts) if parts else "windows_event_without_cmdline"
        return actor, action

    full_log = _unescape_text(
        str(entities.get("full_log") or original.get("full_log") or "")
    )
    if full_log:
        return actor, f"log={full_log[:280]}"

    rule_desc = str(entities.get("rule_description") or "").strip()
    return actor, f"rule_event={rule_desc or 'n/a'}"


def extract_universal_evidence(alert: dict[str, Any]) -> dict[str, Any]:
    entities = extract_entities(alert)
    original = _as_dict(alert.get("original")) or alert
    rule = _as_dict(original.get("rule"))
    agent = _as_dict(original.get("agent"))
    desc = str(alert.get("alert_description") or "")

    # 1. Detection & Risk Summary
    risk_info = _parse_risk_block(_extract_section(desc, "Risiko"))
    event_section = _extract_section(desc, "Event")
    hasil_match = re.search(
        r"-\s*Hasil:\s*([^\n]+)", event_section, flags=re.IGNORECASE
    )
    hasil = hasil_match.group(1).strip() if hasil_match else "n/a"

    # 2. Host, Endpoint & Network Scope (enrichment first, then existing entity/agent fields)
    src_ip = (
        _parse_enrichment_ip(event_section, "IP sumber")
        or str(entities.get("src_ip") or "").strip()
    )
    dst_ip = (
        _parse_enrichment_ip(event_section, "IP tujuan")
        or str(entities.get("dst_ip") or agent.get("ip") or "").strip()
    )
    host_name = str(
        agent.get("name")
        or _as_dict(
            _as_dict(_as_dict(original.get("data")).get("win")).get("system")
        ).get("computer")
        or "n/a"
    ).strip()
    src_scope = _classify_ip_scope(src_ip)
    dst_scope = _classify_ip_scope(dst_ip)

    # 3 & 4. Actor & Action
    actor, action = _extract_universal_action(original, entities)
    actor_priv = (
        "privileged_name"
        if actor.lower() in PRIVILEGED_ACCOUNTS
        else "standard_or_other"
    )

    # 5. GLPI Asset & Alignment
    src_glpi = _parse_glpi_section(_extract_section(desc, "Source"))
    dst_glpi = _parse_glpi_section(_extract_section(desc, "Destination"))
    src_owner = str(src_glpi.get("owner") or "").strip()
    dst_owner = str(dst_glpi.get("owner") or "").strip()
    dst_contact = str(dst_glpi.get("contact") or "").strip()

    if src_owner and dst_owner:
        owner_align = (
            "same_owner"
            if src_owner.lower() == dst_owner.lower()
            else "different_owners"
        )
    elif src_owner or dst_owner:
        owner_align = "partial_owner"
    else:
        owner_align = "no_owner_in_glpi"

    contact_align = (
        "actor_matches_contact"
        if actor != "n/a" and dst_contact and actor.lower() == dst_contact.lower()
        else "no_contact_match"
    )

    # 6. Threat Intel & Enrichment Availability
    ti_text = _extract_section(desc, "Threat Intelligence Enrichment")
    ti_lower = ti_text.lower()
    ti_missing = (
        not ti_text.strip()
        or "belum tersedia" in ti_lower
        or "tidak ditemukan" in ti_lower
    )
    ti_available = not ti_missing and any(
        token in ti_lower
        for token in (
            "skor opencti",
            "verdict:",
            "malicious",
            "author:",
            "pulse",
            "reputation",
        )
    )

    rule_groups = rule.get("groups")
    groups_list = [str(g) for g in rule_groups] if isinstance(rule_groups, list) else []

    return {
        "rule_id": str(rule.get("id") or entities.get("rule_id") or "n/a"),
        "rule_level": str(rule.get("level") or entities.get("rule_level") or "n/a"),
        "rule_description": str(
            rule.get("description") or entities.get("rule_description") or "n/a"
        ),
        "rule_groups": groups_list,
        "decoder": str(original.get("decoder") or entities.get("decoder") or "n/a"),
        "hasil": hasil,
        "risk": risk_info,
        "host": host_name,
        "src_ip": src_ip or "n/a",
        "src_scope": src_scope,
        "dst_ip": dst_ip or "n/a",
        "dst_scope": dst_scope,
        "actor": actor,
        "actor_priv": actor_priv,
        "action": action,
        "src_glpi": src_glpi,
        "dst_glpi": dst_glpi,
        "owner_align": owner_align,
        "contact_align": contact_align,
        "ti_available": ti_available,
    }


def evaluate_alert_triage(alert: dict[str, Any]) -> TriageDecision:
    ev = extract_universal_evidence(alert)
    risk = ev["risk"]
    score_disp = (
        f"{risk['score']} ({risk['level']})"
        if risk["score"] is not None
        else f"n/a ({risk['level']})"
    )

    evidence_brief = (
        f"[1. Risk & Rule] score={score_disp} | outcome={risk['outcome']} | repeat={risk['repeat']} | "
        f"hasil={ev['hasil']} | rule={ev['rule_id']}(lvl={ev['rule_level']},dec={ev['decoder']}) | "
        f"groups={ev['rule_groups']}\n"
        f"[2. Host & Net] host={ev['host']} | src={ev['src_ip']}({ev['src_scope']}) -> "
        f"dst={ev['dst_ip']}({ev['dst_scope']})\n"
        f"[3-4. Actor & Action] actor={ev['actor']}({ev['actor_priv']}) | {ev['action']}\n"
        f"[5-6. GLPI & TI] src_glpi={ev['src_glpi']['summary']} | dst_glpi={ev['dst_glpi']['summary']} | "
        f"owner_align={ev['owner_align']} | contact_align={ev['contact_align']} | "
        f"ti_enrichment={'available' if ev['ti_available'] else 'not_available_or_unmatched'}"
    )

    ip_ctx = record_and_evaluate_ip(
        src_ip=ev["src_ip"],
        dst_ip=ev["dst_ip"],
        rule_id=ev["rule_id"],
        base_risk_level=risk["level"],
    )
    alert["_ip_tracker"] = ip_ctx

    repeat_step = int(ip_ctx.get("repeat_step") or 0)
    base_sev_disp = str(
        ip_ctx.get("base_severity") or risk["level"] or "low"
    ).capitalize()
    eff_sev_disp = str(
        ip_ctx.get("effective_severity")
        or ip_ctx.get("base_severity")
        or risk["level"]
        or "low"
    ).capitalize()
    escalation_status = (
        f"escalated (repeat_step=+{repeat_step})"
        if repeat_step > 0 and eff_sev_disp.lower() != base_sev_disp.lower()
        else "none / no repeat escalation (repeat_step=0)"
    )

    evidence_brief += (
        f"\n[7. Source IP Appearance Count]\n"
        f"- Source IP: {ip_ctx['src_ip']}\n"
        f"- Appearances in 14-Day Window (any attack/action): {ip_ctx['total_src_hits']} "
        f"(same target pair: {ip_ctx['pair_hits']}, distinct targets: {ip_ctx['distinct_targets']})\n"
        f"- Enrichment / Base Risk Level: {base_sev_disp} ({risk['score'] if risk['score'] is not None else 'n/a'})\n"
        f"- Effective Severity: {eff_sev_disp} | Escalation: {escalation_status}"
    )

    return TriageDecision(
        verdict="pending_llm",
        reason=evidence_brief,
        policy_name=None,
        policy_signal="universal_evidence_v1",
        risk_score=risk["score"],
        risk_level=risk["level"],
    )