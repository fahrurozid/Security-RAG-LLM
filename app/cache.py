import hashlib
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine, text
from app.config import DATABASE_URL

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_size=5, max_overflow=10)

CACHE_TTL_SECONDS = 3600

PRIV_ACCOUNTS = frozenset(
    {"root", "admin", "administrator", "system", "postgres", "oracle", "sa", "wheel"}
)
SERVICE_ACCOUNTS = frozenset(
    {"www-data", "nobody", "daemon", "nginx", "apache", "mysql", "git", "backup"}
)
SERVICE_PREFIXES = ("svc", "service", "sys_", "_")

# Words that must never be templatized as entity literals in report text
_UNSAFE_REPLACE_WORDS = frozenset(
    {
        "for",
        "from",
        "port",
        "user",
        "password",
        "root",
        "admin",
        "administrator",
        "system",
        "alert",
        "ssh",
        "ssh2",
        "sudo",
        "cmd",
        "powershell",
        "info",
        "high",
        "medium",
        "low",
        "true",
        "false",
        "none",
        "null",
        "ubuntu",
        "linux",
        "windows",
        "server",
        "database",
        "local",
        "socket",
        "journald",
        "eventchannel",
    }
)

_UUID_RX = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_SID_RX = re.compile(r"\bS-1-\d+(?:-\d+)+\b")
_SYSLOG_TS_RX = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+")
_ISO_TS_RX = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
_IPV4_RX = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HEX_PREFIX_RX = re.compile(r"\b0x[0-9a-fA-F]+\b")
_HEX_RX = re.compile(r"\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{12,}\b")
_NUM_RX = re.compile(r"(?<![A-Za-z0-9_])\d+(?![A-Za-z0-9_])")
_WS_RX = re.compile(r"\s+")


def _as_dict(value) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _account_class(name: str) -> str:
    if not name:
        return "none"
    n = name.lower()
    if n in PRIV_ACCOUNTS or n.startswith("admin") or n.endswith("admin"):
        return "priv"
    if n.endswith("$"):
        return "machine"
    if n in SERVICE_ACCOUNTS or n.startswith(SERVICE_PREFIXES):
        return "service"
    return "normal"


def _ip_scope(value: str) -> str:
    if not value:
        return "none"
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    return "private" if ip.is_private else "public"


def extract_entities(alert: dict) -> dict[str, str]:
    """Extract normalized facts and high-cardinality entities across Linux, Windows, and IDS alerts."""
    original = _as_dict(alert.get("original")) or alert
    rule = _as_dict(original.get("rule"))
    agent = _as_dict(original.get("agent"))
    data = _as_dict(original.get("data"))
    win = _as_dict(data.get("win"))
    eventdata = _as_dict(win.get("eventdata"))
    system = _as_dict(win.get("system"))

    desc = str(alert.get("alert_description", ""))
    glpi_dst_match = re.search(r"# Destination.*?-\s*Nama:\s*([^\n]+)", desc, re.DOTALL)
    outcome_match = re.search(r"\boutcome\s+(\d+)\b", desc)
    band_match = re.search(r"Skor:\s*[\d.]+\s*\((\w+)\)", desc)

    # Threat intel status check
    ti_section = re.search(
        r"# Threat Intelligence Enrichment\n(.*?)(?=\n# |\Z)", desc, flags=re.S
    )
    ti_status = "none"
    if ti_section:
        raw_ti = ti_section.group(1).strip()
        no_match_markers = (
            "tidak ditemukan dalam database opencti",
            "data reputasi belum tersedia",
            "tidak tersedia",
            "verdict: unknown",
            "skor opencti: 0/",
        )
        lines = [ln.strip() for ln in raw_ti.splitlines() if ln.strip()]
        meaningful_lines = [
            ln for ln in lines if not any(m in ln.lower() for m in no_match_markers)
        ]
        if meaningful_lines:
            ti_status = "enriched"

    decoder_raw = original.get("decoder")
    decoder = decoder_raw.get("name") if isinstance(decoder_raw, dict) else decoder_raw

    agent_name = str(agent.get("name") or system.get("computer") or "").strip()
    agent_id = str(agent.get("id") or "").strip()
    agent_ip = str(agent.get("ip") or "").strip()
    glpi_dst_name = glpi_dst_match.group(1).strip() if glpi_dst_match else ""

    src_ip = str(
        data.get("srcip") or data.get("src_ip") or eventdata.get("sourceIp") or ""
    ).strip()

    dst_ip = str(
        data.get("dstip")
        or data.get("dst_ip")
        or data.get("destip")
        or data.get("dest_ip")
        or eventdata.get("destinationIp")
        or agent_ip
        or ""
    ).strip()

    src_port = str(
        data.get("srcport") or data.get("src_port") or eventdata.get("sourcePort") or ""
    ).strip()

    dst_port = str(
        data.get("dstport")
        or data.get("dst_port")
        or data.get("destport")
        or data.get("dest_port")
        or eventdata.get("destinationPort")
        or ""
    ).strip()

    dst_user = str(data.get("dstuser") or eventdata.get("targetUserName") or "").strip()
    if dst_user == "-":
        dst_user = ""

    src_user = str(
        data.get("srcuser") or eventdata.get("subjectUserName") or ""
    ).strip()
    if src_user == "-":
        src_user = ""

    domain_name = str(
        eventdata.get("subjectDomainName") or eventdata.get("targetDomainName") or ""
    ).strip()
    if domain_name == "-":
        domain_name = ""

    command = str(
        data.get("command")
        or eventdata.get("commandLine")
        or eventdata.get("commandline")
        or ""
    ).strip()

    executable = str(
        eventdata.get("newProcessName") or eventdata.get("image") or ""
    ).strip()

    full_log = original.get("full_log")
    full_log = full_log.strip() if isinstance(full_log, str) else ""

    host_parts = []
    if agent_name:
        host_parts.append(agent_name)
    if agent_id:
        host_parts.append(f"Agent ID: {agent_id}")
    if agent_ip:
        host_parts.append(f"Agent IP: {agent_ip}")

    ts_str = str(alert.get("@timestamp") or original.get("timestamp") or "").strip()
    ts_time_match = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", ts_str)
    log_time_match = re.search(r"\b(\d{2}:\d{2}:\d{2})\b", full_log)
    prose_time = (
        ts_time_match.group(1)
        if ts_time_match
        else (log_time_match.group(1) if log_time_match else "")
    )
    clock_times = sorted(
        {m.group(1) for m in (ts_time_match, log_time_match) if m},
        reverse=True,
    )

    return {
        "timestamp": ts_str,
        "prose_time": prose_time,
        "clock_times": clock_times,
        "rule_id": str(rule.get("id") or "").strip(),
        "rule_level": str(rule.get("level") or "").strip(),
        "rule_description": str(rule.get("description") or "").strip(),
        "decoder": str(decoder or "").strip(),
        "location": str(original.get("location") or "").strip(),
        "event_id": str(system.get("eventID") or "").strip(),
        "agent_name": agent_name,
        "agent_id": agent_id,
        "agent_ip": agent_ip,
        "host_agent": " | ".join(host_parts),
        "glpi_dst_name": glpi_dst_name,
        "domain_name": domain_name,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "dst_user": dst_user,
        "src_user": src_user,
        "command": command,
        "executable": executable,
        "full_log": full_log,
        "outcome": outcome_match.group(1) if outcome_match else "unknown",
        "risk_band": band_match.group(1).lower() if band_match else "unknown",
        "ti_status": ti_status,
    }


def _mask_string(text: str, entities: dict[str, str]) -> str:
    """Replace known entities and volatile tokens with canonical placeholders."""
    if not text:
        return ""

    # 1. Replace known entity strings (longest first)
    pairs = [
        (entities[k], f"<{k.upper()}>")
        for k in (
            "glpi_dst_name",
            "agent_name",
            "domain_name",
            "src_ip",
            "dst_ip",
            "dst_user",
            "src_user",
        )
        if entities.get(k)
        and len(entities[k]) >= 3
        and entities[k].lower() not in _UNSAFE_REPLACE_WORDS
    ]
    pairs.sort(key=lambda item: len(item[0]), reverse=True)

    for raw_val, token in pairs:
        pattern = (
            r"(?<![A-Za-z0-9_.\-])" + re.escape(raw_val) + r"(?![A-Za-z0-9_\-]|\.\d)"
        )
        text = re.sub(pattern, token, text, flags=re.IGNORECASE)

    # 2. Replace generic volatile patterns while preserving tool names (python3, ssh2, base64)
    for rx, token in (
        (_UUID_RX, "<UUID>"),
        (_SID_RX, "<SID>"),
        (_ISO_TS_RX, "<TS>"),
        (_IPV4_RX, "<IP>"),
        (_HEX_PREFIX_RX, "<HEX>"),
        (_HEX_RX, "<HEX>"),
        (_NUM_RX, "<N>"),
    ):
        text = rx.sub(token, text)

    return _WS_RX.sub(" ", text).strip()


def _normalize_log_template(entities: dict[str, str]) -> str:
    """Produce a behavioral template from plain syslog or structured JSON (Windows/IDS)."""
    full_log = entities.get("full_log", "")
    if not full_log:
        return ""

    # Structured JSON log (Windows EventChannel / Sysmon / Suricata)
    if full_log.startswith("{"):
        parsed = _as_dict(full_log)
        win = _as_dict(parsed.get("win"))
        if win:
            sys_info = _as_dict(win.get("system"))
            evt_data = _as_dict(win.get("eventdata"))
            parts = []
            for k in ("providerName", "channel", "eventID", "severityValue"):
                if sys_info.get(k):
                    parts.append(f"{k}={sys_info[k]}")
            for k, v in sorted(evt_data.items()):
                if v not in (None, "", "-"):
                    parts.append(f"{k}={v}")
            return _mask_string(" | ".join(parts), entities)

        flat = [
            f"{k}={v}"
            for k, v in sorted(parsed.items())
            if isinstance(v, (str, int, float, bool))
            and k.lower() not in {"timestamp", "flow_id"}
        ]
        return _mask_string(" | ".join(flat), entities)

    # Plain-text syslog (Linux sshd, sudo, auditd, etc.)
    stripped = _SYSLOG_TS_RX.sub("", full_log)
    return _mask_string(stripped, entities)


def behavioral_fingerprint(
    alert: dict, model: str, triage_key: str | None = None
) -> str | None:
    """
    Build a SHA-256 behavioral key for identical and near-identical alerts.
    Returns None when caching is unsafe (e.g., Threat Intel hit or missing evidence).
    """
    entities = extract_entities(alert)

    if entities["ti_status"] == "enriched":
        return None

    ip_ctx = (
        alert.get("_ip_tracker") if isinstance(alert.get("_ip_tracker"), dict) else {}
    )
    if int(ip_ctx.get("repeat_step") or 0) > 0:
        return None

    log_template = _normalize_log_template(entities)
    masked_command = _mask_string(entities["command"], entities)
    masked_exec = _mask_string(entities["executable"], entities)

    if not (log_template or masked_command or masked_exec or entities["rule_id"]):
        return None

    signature = {
        "v": "v1-cache-4",
        "model": model,
        "triage_key": triage_key,
        "rule_id": entities["rule_id"],
        "rule_level": entities["rule_level"],
        "decoder": entities["decoder"],
        "location": entities["location"],
        "event_id": entities["event_id"],
        "log_template": log_template,
        "command": masked_command,
        "executable": masked_exec,
        "outcome": entities["outcome"],
        "risk_band": entities["risk_band"],
        "src_user_class": _account_class(entities["src_user"]),
        "dst_user_class": _account_class(entities["dst_user"]),
        "src_ip_scope": _ip_scope(entities["src_ip"]),
        "dst_ip_scope": _ip_scope(entities["dst_ip"]),
    }

    serialized = json.dumps(
        signature, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def templatize_report(report: str, alert: dict) -> str:
    """Convert a generated v1 Markdown report into a reusable template."""
    entities = extract_entities(alert)
    templated = report

    full_log = entities.get("full_log", "")
    if (
        full_log
        and not full_log.startswith("{")
        and "\n" not in full_log
        and len(full_log) >= 12
    ):
        templated = templated.replace(full_log, "{{FULL_LOG}}")

    slots = [
        ("GLPI_DST_NAME", entities.get("glpi_dst_name", "")),
        ("AGENT_NAME", entities.get("agent_name", "")),
        ("SRC_IP", entities.get("src_ip", "")),
        ("DST_IP", entities.get("dst_ip", "")),
        ("SRC_PORT", entities.get("src_port", "")),
        ("DST_PORT", entities.get("dst_port", "")),
        ("DST_USER", entities.get("dst_user", "")),
        ("SRC_USER", entities.get("src_user", "")),
    ]

    seen_values: dict[str, str] = {}
    safe_pairs: list[tuple[str, str]] = []
    for slot_name, val in slots:
        if not val or len(val) < 3 or val.lower() in _UNSAFE_REPLACE_WORDS:
            continue
        if val in seen_values and seen_values[val] != slot_name:
            continue
        seen_values[val] = slot_name
        safe_pairs.append((val, f"{{{{{slot_name}}}}}"))

    safe_pairs.sort(key=lambda pair: len(pair[0]), reverse=True)

    for raw_val, placeholder in safe_pairs:
        flexible_val = re.sub(r"[-‐‑‒–—]", r"[-‐‑‒–—]", re.escape(raw_val))
        pattern = r"(?<![A-Za-z0-9_.\-])" + flexible_val + r"(?![A-Za-z0-9_.\-])"
        templated = re.sub(pattern, placeholder, templated)

    # 3. Replace event clock times (HH:MM:SS) in prose so cached reports don't keep stale times
    for clock_str in entities.get("clock_times", []):
        templated = re.sub(rf"\b{re.escape(clock_str)}\b", "{{PROSE_TIME}}", templated)

    return templated


def hydrate_report(templated_report: str, alert: dict) -> str:
    """Fill a cached template with the incoming alert's exact entities and header facts."""
    entities = extract_entities(alert)
    hydrated = templated_report

    for key in (
        "FULL_LOG",
        "GLPI_DST_NAME",
        "AGENT_NAME",
        "SRC_IP",
        "DST_IP",
        "SRC_PORT",
        "DST_PORT",
        "DST_USER",
        "SRC_USER",
        "PROSE_TIME",
    ):
        val = entities.get(key.lower(), "")
        if val:
            hydrated = hydrated.replace(f"{{{{{key}}}}}", val)

    header_overrides = {}
    if entities["timestamp"]:
        header_overrides["- Tanggal & Waktu:"] = (
            f"- Tanggal & Waktu: {entities['timestamp']}"
        )
    if entities["src_ip"]:
        header_overrides["- Source IP:"] = f"- Source IP: {entities['src_ip']}"
    if entities["dst_ip"]:
        header_overrides["- Destination IP:"] = (
            f"- Destination IP: {entities['dst_ip']}"
        )
    if entities["dst_port"]:
        header_overrides["- Destination Port:"] = (
            f"- Destination Port: {entities['dst_port']}"
        )
    if entities["host_agent"]:
        header_overrides["- Host / Agent:"] = (
            f"- Host / Agent: {entities['host_agent']}"
        )

    score_match = re.search(
        r"Skor:\s*([0-9]+(?:\.[0-9]+)?)",
        str(alert.get("alert_description") or ""),
        flags=re.IGNORECASE,
    )
    if score_match:
        header_overrides["- Risk Score:"] = f"- Risk Score: {score_match.group(1)}"

    if entities["risk_band"] and entities["risk_band"] != "unknown":
        header_overrides["- Severity:"] = (
            f"- Severity: {entities['risk_band'].capitalize()}"
        )

    updated_lines = []
    for line in hydrated.splitlines():
        replaced = False
        for prefix, new_line in header_overrides.items():
            if line.startswith(prefix):
                updated_lines.append(new_line)
                replaced = True
                break
        if not replaced:
            updated_lines.append(line)

    return "\n".join(updated_lines)


def get_cached_report(fingerprint: str) -> str | None:
    """Return a valid cached report template (within 1 hour) and increment reuse_count."""
    query = text("""
        UPDATE analysis_cache
        SET reuse_count = reuse_count + 1
        WHERE exact_fingerprint = :fingerprint
          AND expires_at > NOW()
        RETURNING report
    """)
    with engine.begin() as connection:
        return connection.execute(
            query, {"fingerprint": fingerprint}
        ).scalar_one_or_none()


def save_cached_report(fingerprint: str, model: str, report_template: str) -> None:
    """Save a templatized report for 1-hour exact and near-identical reuse."""
    query = text("""
        INSERT INTO analysis_cache (
            exact_fingerprint,
            model_name,
            report,
            expires_at
        )
        VALUES (
            :fingerprint,
            :model,
            :report,
            :expires_at
        )
        ON CONFLICT (exact_fingerprint)
        DO UPDATE SET
            model_name = EXCLUDED.model_name,
            report = EXCLUDED.report,
            created_at = NOW(),
            expires_at = EXCLUDED.expires_at,
            reuse_count = 0
    """)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=CACHE_TTL_SECONDS)
    with engine.begin() as connection:
        connection.execute(
            query,
            {
                "fingerprint": fingerprint,
                "model": model,
                "report": report_template,
                "expires_at": expires_at,
            },
        )
