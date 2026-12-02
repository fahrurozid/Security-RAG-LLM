"""
app/signature.py

Identity-free "view" of an alert + the cache key derived from it.

Design rule (this is what makes reuse safe):
    The cache key is a hash of EXACTLY what the LLM is allowed to see.
    Two alerts share a cached analysis iff the LLM would have received the same
    input for both. Anything the key does not cover, the LLM does not see, so it
    cannot influence the cached analysis.

Variable parts (IP, account, hostname, timestamps, pids, ports, hashes...) are
masked out of the raw log, so "same behavior, different user/IP" collapses to the
same view. Anything the masker does not recognise stays in the template and
produces a different key -> cache MISS (safe direction), never a wrong reuse.

Pure Python, no I/O.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re

# Bump when the prompt or the view schema changes: old cache entries stop matching.
PROMPT_VERSION = "v2.0"

PRIV_ACCOUNTS = frozenset(
    {"root", "admin", "administrator", "system", "postgres", "oracle", "sa", "wheel"}
)
SERVICE_NAMES = frozenset(
    {"www-data", "nobody", "daemon", "nginx", "apache", "mysql", "git", "backup"}
)
SERVICE_PREFIXES = ("svc", "service", "sys_", "_")

# JSON keys (lower-case) whose values are identities, mapped to a placeholder label.
SLOT_KEYS = {
    "srcip": "SRC_IP", "src_ip": "SRC_IP", "sourceip": "SRC_IP",
    "clientip": "SRC_IP", "client_ip": "SRC_IP",
    "dstip": "DST_IP", "dst_ip": "DST_IP", "destinationip": "DST_IP",
    "srcuser": "SRC_USER", "dstuser": "DST_USER",
    "username": "USER", "user": "USER", "account": "USER",
    "targetusername": "USER", "targetuser": "USER", "subjectusername": "USER",
    "computer": "HOST", "hostname": "HOST",
}

# Values that must never be masked (would corrupt the template's meaning).
_MASK_STOPLIST = frozenset(
    {"for", "from", "port", "user", "password", "invalid", "accepted", "failed",
     "publickey", "session", "opened", "closed", "command", "none", "null", "true", "false"}
)

BEHAVIOR_FIELDS = (
    "event", "service", "process", "executable", "parent_process", "command",
    "platform", "architecture",
)

_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_SYSLOG_TS = re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b")
_ISO_TS = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HEX = re.compile(r"\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{12,}\b")
_NUM = re.compile(r"\d+")
_WS = re.compile(r"\s+")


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


def _collect_pairs(original: dict) -> list[tuple[str, str]]:
    """(label, value) for every identity-bearing field found anywhere in the alert."""
    pairs: list[tuple[str, str]] = []

    def walk(obj):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if isinstance(value, (dict, list)):
                    walk(value)
                elif isinstance(value, (str, int)) and str(key).lower() in SLOT_KEYS:
                    text = str(value).strip()
                    if text:
                        pairs.append((SLOT_KEYS[str(key).lower()], text))
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(original)

    agent = _as_dict(original.get("agent"))
    if agent.get("name"):
        pairs.append(("HOST", str(agent["name"])))
    if agent.get("ip"):
        pairs.append(("AGENT_IP", str(agent["ip"])))
    return pairs


def mask_text(text: str, pairs: list[tuple[str, str]]) -> str:
    """Replace known identities with <LABEL>, then generic variables with <TS>/<IP>/<N>..."""
    if not text:
        return ""

    for label, value in sorted(pairs, key=lambda p: -len(p[1])):
        if len(value) < 3 or value.lower() in _MASK_STOPLIST:
            continue
        pattern = (
            r"(?<![A-Za-z0-9_.\-])" + re.escape(value) + r"(?![A-Za-z0-9_\-]|\.\d)"
        )
        text = re.sub(pattern, f"<{label}>", text, flags=re.IGNORECASE)

    for rx, token in (
        (_UUID, "<UUID>"), (_SYSLOG_TS, "<TS>"), (_ISO_TS, "<TS>"), (_MAC, "<MAC>"),
        (_IPV4, "<IP>"), (_HEX, "<HEX>"), (_NUM, "<N>"),
    ):
        text = rx.sub(token, text)

    return _WS.sub(" ", text).strip()


def account_class(name: str) -> str:
    n = name.lower()
    if n in PRIV_ACCOUNTS or n.startswith("admin") or n.endswith("admin"):
        return "priv"
    if n.endswith("$"):
        return "machine"
    if n in SERVICE_NAMES or n.startswith(SERVICE_PREFIXES):
        return "service"
    return "normal"


def ip_scope(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    return "private" if ip.is_private else "public"


def _enrichment_context(alert: dict) -> dict:
    """Bucketed facts from the enrichment text (Indonesian format used by this SOC)."""
    desc = str(alert.get("alert_description", ""))
    band = re.search(r"Skor:\s*[\d.]+\s*\((\w+)\)", desc)
    crit = re.search(r"kritikalitas aset\s*([\d.]+)", desc, flags=re.IGNORECASE)

    return {
        "risk_band": band.group(1).lower() if band else None,
        "asset_criticality": crit.group(1) if crit else None,
        "ti_status": _ti_status(desc),
    }


# Lines that mean "nothing known about this IP". Anything else in the section is treated
# as a threat-intel hit (fail-safe: unknown wording -> not cacheable).
_TI_NOTHING_KNOWN = ("Tidak ditemukan dalam database OpenCTI", "Data reputasi belum tersedia")


def _ti_status(desc: str) -> str:
    section = re.search(r"# Threat Intelligence Enrichment\n(.*?)(?=\n# |\Z)", desc, flags=re.S)
    if not section:
        return "na"
    lines = [ln.strip() for ln in section.group(1).splitlines() if ln.strip()]
    clean = all(any(ok in ln for ok in _TI_NOTHING_KNOWN) for ln in lines)
    return "none" if clean else "enriched"   # 'enriched' is identity-specific -> never cached


def build_view(alert: dict, behavior: dict) -> tuple[dict, bool, list[str]]:
    """
    Return (view, cacheable, identity_values).

    view            identity-free dict: what the LLM sees AND what the key hashes
    cacheable       False when reuse would be unsafe (TI hit, or not enough evidence)
    identity_values literal identities of THIS alert, used to leak-check LLM output
    """
    original = _as_dict(alert.get("original")) or alert
    rule = _as_dict(original.get("rule"))
    pairs = _collect_pairs(original)

    full_log = original.get("full_log")
    full_log = full_log if isinstance(full_log, str) else ""

    decoder = original.get("decoder")
    decoder = decoder.get("name") if isinstance(decoder, dict) else decoder

    accounts: dict[str, set] = {}
    ips: dict[str, set] = {}
    for label, value in pairs:
        if label.endswith("USER") or label == "USER":
            accounts.setdefault(label, set()).add(account_class(value))
        elif label in ("SRC_IP", "DST_IP"):
            ips.setdefault(label, set()).add(ip_scope(value))

    ctx = _enrichment_context(alert)
    ctx["accounts"] = {k: "|".join(sorted(v)) for k, v in sorted(accounts.items())}
    ctx["ips"] = {k: "|".join(sorted(v)) for k, v in sorted(ips.items())}

    view = {
        "rule": {
            "id": str(rule.get("id") or ""),
            "level": rule.get("level"),
            "description": rule.get("description"),
            "groups": sorted(str(g) for g in (rule.get("groups") or [])),
        },
        "decoder": decoder,
        "location": original.get("location"),
        "log_template": mask_text(full_log, pairs),
        "behavior": {
            **{k: behavior.get(k) for k in BEHAVIOR_FIELDS},
            "activity": sorted(behavior.get("activity") or [], key=str.casefold),
            "framework_ids": sorted(behavior.get("framework_ids") or []),
        },
        "context": ctx,
    }

    has_evidence = bool(
        view["log_template"]
        or view["behavior"]["command"]
        or view["behavior"]["executable"]
        or view["behavior"]["activity"]
    )
    cacheable = has_evidence and ctx["ti_status"] != "enriched"

    return view, cacheable, [v for _, v in pairs]


def view_key(view: dict, model: str) -> str:
    payload = {"prompt": PROMPT_VERSION, "model": model, "view": view}
    blob = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
