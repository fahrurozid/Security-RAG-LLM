import json
import re
import urllib.error
import urllib.request

from app.prompts.loader import load_rag_system_prompt

DEFAULT_NUM_CTX = 20000
DEFAULT_NUM_PREDICT = 20000

_PLAYBOOK_FIELDS = (
    "Name",
    "MITRE Tactic",
    "Log Sources to Investigate",
    "Key Indicators",
    "Decision for Escalation",
    "Containment and Further Analysis",
)

_PIPELINE_FIELD_REPLACEMENTS = (
    (re.compile(r"\b_?ip_tracker_?\b", flags=re.IGNORECASE), "pelacakan IP berulang"),
    (
        re.compile(r"\brepeat_step\s*=\s*\d+\b", flags=re.IGNORECASE),
        "eskalasi pengulangan aktif",
    ),
    (re.compile(r"\brepeat_step\b", flags=re.IGNORECASE), "tingkat pengulangan"),
    (
        re.compile(r"\btotal_src_hits\b", flags=re.IGNORECASE),
        "total kemunculan IP sumber",
    ),
    (re.compile(r"\bpair_hits\b", flags=re.IGNORECASE), "kemunculan pasangan IP"),
    (re.compile(r"\bdistinct_targets\b", flags=re.IGNORECASE), "jumlah target berbeda"),
    (re.compile(r"\beffective_severity\b", flags=re.IGNORECASE), "severity efektif"),
    (re.compile(r"\bbase_severity\b", flags=re.IGNORECASE), "severity awal"),
    (re.compile(r"\bfiredtimes\b", flags=re.IGNORECASE), "jumlah pemicuan rule"),
)


def _ollama_chat(
    base_url: str,
    model: str,
    messages: list[dict],
    *,
    temperature: float = 0.0,
    num_ctx: int = DEFAULT_NUM_CTX,
    num_predict: int = DEFAULT_NUM_PREDICT,
    think: str = "low",
    unload_after: bool = False,
) -> tuple[str, dict]:
    """Send one report-generation request to Ollama."""
    effective_ctx = max(int(num_ctx), DEFAULT_NUM_CTX)
    effective_predict = max(int(num_predict), DEFAULT_NUM_PREDICT)

    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": think,
        "options": {
            "temperature": temperature,
            "seed": 42,
            "num_ctx": effective_ctx,
            "num_predict": effective_predict,
        },
        "keep_alive": 0 if unload_after else "30m",
    }

    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=900) as response:
            result = json.loads(response.read().decode("utf-8"))

    except urllib.error.HTTPError as exc:
        error_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"Ollama rejected the request (HTTP {exc.code}): {error_body}"
        ) from exc

    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not reach Ollama at {base_url}: {exc}") from exc

    msg = result.get("message", {})
    thinking = msg.get("thinking", "")

    print("Generation status:", result.get("done"))
    print("Stop reason:", result.get("done_reason"))
    print("Prompt tokens:", result.get("prompt_eval_count"))
    print("Generated tokens:", result.get("eval_count"))
    print("Ollama total:", result.get("total_duration", 0) / 1e9, "s")
    print("Model load:", result.get("load_duration", 0) / 1e9, "s")
    print("Prompt evaluation:", result.get("prompt_eval_duration", 0) / 1e9, "s")
    print("Token generation:", result.get("eval_duration", 0) / 1e9, "s")
    print("Thinking chars:", len(thinking))

    eval_time = result.get("eval_duration", 0) / 1e9
    eval_count = result.get("eval_count", 0)

    if eval_time > 0:
        print("Generation speed:", round(eval_count / eval_time, 2), "tokens/s")

    content = msg.get("content", "").strip()

    if not content:
        raise RuntimeError("Ollama returned empty message.content.")

    return content, result


def _extract_playbook_fields_from_text(content: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    if not content:
        return fields

    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cells) >= 2:
                col, val = cells[0], "|".join(cells[1:]).strip()
                if (
                    col
                    and col.lower() not in {"column name", "---"}
                    and not set(col) <= {"-", ":"}
                ):
                    fields[col] = re.sub(
                        r"<br\s*/?>", "\n", val, flags=re.IGNORECASE
                    ).strip()

    if fields:
        return fields

    for sec in _PLAYBOOK_FIELDS:
        m = re.search(
            rf"(?:^|\n)(?:#+\s*)?{re.escape(sec)}\s*[:\n]\s*(.+?)(?=\n(?:#+\s*)?(?:{'|'.join(re.escape(s) for s in _PLAYBOOK_FIELDS)})|\Z)",
            content,
            flags=re.S | re.I,
        )
        if m:
            fields[sec] = re.sub(
                r"<br\s*/?>", "\n", m.group(1), flags=re.IGNORECASE
            ).strip()

    return fields


def _extract_playbook_summary(item: dict, max_chars: int = 2400) -> dict[str, str]:
    raw_desc = (item.get("description") or "").strip()
    parsed = _extract_playbook_fields_from_text(raw_desc)

    name = (item.get("name") or parsed.get("Name") or "").strip()
    tactic = (
        item.get("mitre_tactic")
        or item.get("category")
        or parsed.get("MITRE Tactic")
        or ""
    ).strip()
    log_sources = (
        item.get("log_sources_to_investigate")
        or parsed.get("Log Sources to Investigate")
        or ""
    ).strip()
    key_indicators = (
        item.get("key_indicators") or parsed.get("Key Indicators") or ""
    ).strip()
    escalation = (
        item.get("decision_for_escalation")
        or parsed.get("Decision for Escalation")
        or ""
    ).strip()
    containment = (
        item.get("containment_and_further_analysis")
        or parsed.get("Containment and Further Analysis")
        or ""
    ).strip()

    sections: list[str] = []
    if name:
        sections.append(f"Name: {name}")
    if tactic:
        sections.append(f"MITRE Tactic: {tactic}")
    if log_sources:
        sections.append(f"Log Sources to Investigate: {log_sources}")
    if key_indicators:
        sections.append(f"Key Indicators: {key_indicators}")
    if escalation:
        sections.append(f"Decision for Escalation: {escalation}")
    if containment:
        sections.append(f"Containment and Further Analysis: {containment}")

    summary = "\n\n".join(sections) if sections else " ".join(raw_desc.split())
    if len(summary) > max_chars:
        summary = summary[:max_chars].rstrip() + "\n..."

    return {
        "name": name,
        "mitre_tactic": tactic,
        "log_sources_to_investigate": log_sources,
        "key_indicators": key_indicators,
        "decision_for_escalation": escalation,
        "containment_and_further_analysis": containment,
        "description": summary,
    }


def _compact_candidates(candidates: list[dict], desc_limit: int = 400) -> list[dict]:
    """Keep retrieved knowledge concise before sending it to the LLM."""

    compact = []

    for item in candidates:
        raw_desc = (item.get("description") or "").strip()
        fw = str(item.get("framework") or "").lower()

        if fw == "playbook":
            pb = _extract_playbook_summary(item, max_chars=2400)
            compact.append(
                {
                    "framework": "playbook",
                    "external_id": item.get("external_id"),
                    "name": pb["name"] or item.get("name"),
                    "data_type": item.get("data_type", "attack-playbook"),
                    "category": pb["mitre_tactic"] or item.get("category"),
                    "mitre_ids": item.get("mitre_ids"),
                    "log_sources_to_investigate": pb["log_sources_to_investigate"],
                    "key_indicators": pb["key_indicators"],
                    "decision_for_escalation": pb["decision_for_escalation"],
                    "containment_and_further_analysis": pb[
                        "containment_and_further_analysis"
                    ],
                }
            )
            continue

        limit = (
            1200
            if fw
            in {
                "triage_evidence",
                "triage_playbook",
                "triage_decision",
                "triage_precedent",
            }
            else desc_limit
        )
        desc = raw_desc
        if len(desc) > limit:
            desc = desc[:limit].rstrip() + "..."

        entry = {
            "framework": item.get("framework"),
            "external_id": item.get("external_id"),
            "name": item.get("name"),
            "data_type": item.get("data_type"),
            "description": desc,
        }

        if fw == "d3fend":
            entry["attack_ids"] = item.get("attack_ids", [])

        compact.append(entry)

    return compact


def _as_dict(value):
    """Convert a JSON string to a dictionary when possible."""

    if isinstance(value, dict):
        return value

    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    return {}


def _clean_alert_context(alert: dict) -> dict:
    """Remove duplicate Windows boilerplate, raw event JSON, and rule candidates to save prompt tokens."""

    context = dict(alert)
    original = _as_dict(context.get("original"))

    if original:
        event = _as_dict(original.get("event"))
        if event:
            event.pop("original", None)
            if event:
                original["event"] = event
            else:
                original.pop("event", None)

        rule = _as_dict(original.get("rule"))
        rule.pop("candidates", None)
        original["rule"] = rule

        data = _as_dict(original.get("data"))
        win = _as_dict(data.get("win"))
        if win:
            system = _as_dict(win.get("system"))
            system.pop("message", None)
            win["system"] = system
            data["win"] = win
            original["data"] = data
            if isinstance(original.get("full_log"), str) and original[
                "full_log"
            ].lstrip().startswith("{"):
                original.pop("full_log", None)

        context["original"] = original

    return context


def _build_fakta_from_alert(alert: dict) -> dict:
    """Build deterministic factual overrides from _ip_tracker when present."""
    fakta: dict[str, str] = {}
    tracker = _as_dict(alert.get("_ip_tracker"))
    if not tracker:
        original = _as_dict(alert.get("original"))
        tracker = _as_dict(original.get("_ip_tracker"))

    base_sev = str(tracker.get("base_severity") or "").strip().lower()
    eff_sev = str(tracker.get("effective_severity") or "").strip().lower()
    distinct_targets = tracker.get("distinct_targets")

    rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}

    if eff_sev:
        eff_label = eff_sev.capitalize()
        if base_sev in rank and eff_sev in rank and rank[eff_sev] > rank[base_sev]:
            if isinstance(distinct_targets, int) and distinct_targets > 1:
                reason = f"aktivitas berulang dari IP sumber tercatat pada {distinct_targets} target berbeda"
            else:
                reason = "aktivitas berulang dari IP sumber tercatat pada pelacakan IP"
            fakta["Severity"] = (
                f"{eff_label} - (dinaikan dari sebelumnya, karena {reason})"
            )
        else:
            fakta["Severity"] = eff_label

    return fakta


def _get_path(data: dict, path: str):
    """Read a nested dictionary path safely."""

    current = data

    for key in path.split("."):
        if not isinstance(current, dict):
            return None

        current = current.get(key)

    return current


def _first_value(data: dict, paths: list[str]):
    """Return the first non-empty value from a list of paths."""

    for path in paths:
        value = _get_path(data, path)

        if value is None or value == "":
            continue

        if isinstance(value, (dict, list)):
            continue

        return str(value).strip()

    return None


def _display(value, limit: int = 500) -> str:
    """Convert a value to safe, concise report text."""

    if value is None:
        return "Informasi tidak tersedia"

    value = str(value).strip()

    if not value:
        return "Informasi tidak tersedia"

    if len(value) > limit:
        return value[:limit].rstrip() + "..."

    return value


def _list_text(value, limit: int = 3) -> list[str]:
    """Normalize a cached list of explanations or factors."""

    if not isinstance(value, list):
        return []

    result = []

    for item in value:
        if isinstance(item, str):
            text_val = item.strip()
        elif isinstance(item, dict):
            text_val = (
                item.get("description") or item.get("name") or item.get("summary") or ""
            )
            text_val = str(text_val).strip()
        else:
            continue

        if text_val:
            result.append(text_val)

        if len(result) >= limit:
            break

    return result


def _extract_incident_fields(alert: dict) -> dict:
    """Extract incident facts from the current raw alert only."""

    alert = dict(alert)
    original = _as_dict(alert.get("original"))

    if not original:
        original = alert

    agent = _as_dict(original.get("agent"))
    rule = _as_dict(original.get("rule"))
    data = _as_dict(original.get("data"))
    win = _as_dict(data.get("win"))
    system = _as_dict(win.get("system"))

    lookup = {
        **alert,
        "original": original,
    }

    command = _first_value(
        lookup,
        [
            "command",
            "command_line",
            "process.command_line",
            "original.command",
            "original.command_line",
            "original.process.command_line",
            "original.data.win.eventdata.commandLine",
            "original.data.win.eventdata.commandline",
        ],
    )

    executable = _first_value(
        lookup,
        [
            "executable",
            "process.executable",
            "original.executable",
            "original.process.executable",
            "original.data.win.eventdata.image",
            "original.data.win.eventdata.newProcessName",
        ],
    )

    process_name = _first_value(
        lookup,
        [
            "process.name",
            "original.process.name",
            "original.data.win.eventdata.processName",
            "original.data.win.eventdata.image",
            "original.data.win.eventdata.newProcessName",
        ],
    )

    parent_process_name = _first_value(
        lookup,
        [
            "original.data.win.eventdata.parentProcessName",
        ],
    )

    event_id = _first_value(
        lookup,
        [
            "original.data.win.system.eventID",
        ],
    )

    timestamp = _first_value(
        lookup,
        [
            "@timestamp",
            "timestamp",
            "original.timestamp",
            "original.full_log.timestamp",
        ],
    )

    agent_name = agent.get("name") or _first_value(
        lookup, ["agent.name", "original.agent.name"]
    )
    agent_id = agent.get("id") or _first_value(
        lookup, ["agent.id", "original.agent.id"]
    )
    agent_ip = agent.get("ip") or _first_value(
        lookup, ["agent.ip", "original.agent.ip"]
    )

    host = system.get("computer") or _first_value(
        lookup,
        [
            "host.name",
            "hostname",
            "original.host.name",
            "original.data.win.system.computer",
        ],
    )

    host_parts = []

    if host:
        host_parts.append(str(host))
    elif agent_name:
        host_parts.append(str(agent_name))

    if agent_id:
        host_parts.append(f"Agent ID: {agent_id}")

    if agent_ip:
        host_parts.append(f"Agent IP: {agent_ip}")

    host_agent = " | ".join(host_parts) if host_parts else None

    source_ip = _first_value(
        lookup,
        [
            "source.ip",
            "source_ip",
            "src_ip",
            "srcip",
            "original.source.ip",
            "original.data.srcip",
            "original.data.src_ip",
            "original.data.win.eventdata.sourceIp",
        ],
    )

    destination_ip = _first_value(
        lookup,
        [
            "destination.ip",
            "destination_ip",
            "dst_ip",
            "dstip",
            "dest_ip",
            "destip",
            "original.destination.ip",
            "original.data.dstip",
            "original.data.dst_ip",
            "original.data.destip",
            "original.data.dest_ip",
            "original.data.win.eventdata.destinationIp",
        ],
    )

    if not destination_ip and agent_ip:
        destination_ip = str(agent_ip).strip()

    destination_port = _first_value(
        lookup,
        [
            "destination.port",
            "destination_port",
            "dst_port",
            "dest_port",
            "original.destination.port",
            "original.data.dstport",
            "original.data.dst_port",
            "original.data.destport",
            "original.data.dest_port",
            "original.data.win.eventdata.destinationPort",
        ],
    )

    log_source = _first_value(
        lookup,
        [
            "location",
            "original.location",
            "decoder.name",
            "original.decoder.name",
            "original.data.win.system.providerName",
        ],
    )

    rule_id = rule.get("id") or _first_value(
        lookup,
        ["rule.id", "original.rule.id"],
    )

    rule_level = rule.get("level") or _first_value(
        lookup,
        ["rule.level", "original.rule.level"],
    )

    rule_description = rule.get("description") or _first_value(
        lookup,
        ["rule.description", "original.rule.description"],
    )

    full_log = _first_value(
        lookup,
        [
            "full_log",
            "original.full_log",
        ],
    )

    event_message = system.get("message") or _first_value(
        lookup,
        [
            "original.data.win.system.message",
            "event.message",
        ],
    )

    observed_activity = command or executable or process_name

    if observed_activity:
        incident_name = f"Aktivitas proses: {observed_activity}"
        incident_category = "Aktivitas proses"
    elif event_message:
        incident_name = "Aktivitas sistem terdeteksi"
        incident_category = "Aktivitas sistem"
    else:
        incident_name = "Aktivitas keamanan terdeteksi"
        incident_category = "Aktivitas keamanan"

    return {
        "incident_name": incident_name,
        "incident_category": incident_category,
        "timestamp": timestamp,
        "log_source": log_source,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "host_agent": host_agent,
        "severity": (
            f"Level Wazuh {rule_level} "
            "(tingkat keparahan insiden belum terkonfirmasi)"
            if rule_level is not None
            else None
        ),
        "rule_id": rule_id,
        "command": command,
        "executable": executable,
        "process_name": process_name,
        "rule_description": rule_description,
        "event_message": event_message,
        "full_log": full_log,
        "parent_process_name": parent_process_name,
        "event_id": event_id,
    }


def _parse_behavior_response(content: str) -> tuple[str, dict]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "LLM did not return valid JSON for behavior analysis."
        ) from exc

    if not isinstance(data, dict):
        raise ValueError("LLM response must be a JSON object.")

    report = data.get("report")
    behavior_analysis = data.get("behavior_analysis")

    if not isinstance(report, str) or not report.strip():
        raise ValueError("LLM response is missing a valid report.")

    if not isinstance(behavior_analysis, dict):
        raise ValueError("LLM response is missing behavior_analysis.")

    return report.strip(), behavior_analysis


def _sanitize_report_text(report: str) -> str:
    """Clean residual internal pipeline field names, playbook slugs, and stray bullets."""
    if not report:
        return report

    text_out = report

    for pattern, replacement in _PIPELINE_FIELD_REPLACEMENTS:
        text_out = pattern.sub(replacement, text_out)

    text_out = re.sub(
        r"\bplaybook\s+[A-Za-z0-9_]+\b",
        "panduan pemeriksaan internal",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"\bplaybook\b",
        "panduan pemeriksaan",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"(Berdasarkan kerangka kerja MITRE ATT&CK,\s*)motif ini berkaitan dengan teknik\s+(T\d{4}(?:\.\d{3})?\s*[–-]\s*[^.\n]+?)\s+tidak relevan\b[^.\n]*\.?",
        r"\1belum ada teknik yang terdukung bukti log pada alert ini; kandidat \2 dari retrieval belum relevan dengan bukti yang tercatat.",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"\bTeknik\s+ini\s+relevan\s+karena\s+(?:adanya\s+)?",
        "Adanya ",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"\bAlternatifnya\s*,?\s*",
        "Kemungkinan lain yang juga perlu diperiksa, ",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"\s*\(?\bjumlah\s+pemicuan\s+rule\s*=?\s*\d+\b\)?",
        "",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"^(\s*-\s*(?:Ticket ID|Waktu Pelaporan / Ticket Created|Durasi Analisis):\s*)\((?:belum\s+dibuat|belum\s+ditentukan|tidak\s+ada)\)\s*$",
        r"\1Informasi tidak tersedia",
        text_out,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    text_out = re.sub(
        r"^(\s*-\s*Status Mitigasi:\s*)Tidak ada tindakan mitigasi yang tercatat\.?\s*$",
        r"\1Informasi tidak tersedia",
        text_out,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    text_out = re.sub(
        r"\b(?:tracker\s+IP|IP\s+tracker)\b",
        "pelacakan IP berulang",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"\b(\d+)\s+hit\s+pasangan\b",
        r"\1 kali kemunculan pasangan IP sumber dan target",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"\b(\d+)\s+hit\s+total\b",
        r"\1 kali kemunculan total IP sumber",
        text_out,
        flags=re.IGNORECASE,
    )
    text_out = re.sub(
        r"(\bSeverity\s*:\s*)(High|Critical|Medium|Low)\s*\((?:effective[^)\n]*|(?:severity\s+)?efektif[^)\n]*)\)",
        lambda m: (
            f"{m.group(1)}{m.group(2).capitalize()} - (dinaikan dari sebelumnya, "
            "karena aktivitas berulang dari IP sumber tercatat pada beberapa target)"
            if m.group(2).lower() in {"high", "critical"}
            else f"{m.group(1)}{m.group(2).capitalize()}"
        ),
        text_out,
        flags=re.IGNORECASE,
    )

    # Normalize section headings first so downstream section regexes match reliably.
    text_out = re.sub(
        r"^(?!##\s+)(?:\*\*)?(Klasifikasi Triage|Informasi Insiden|Analisis Insiden|Analisis Dampak|Rekomendasi)(?:\*\*)?\s*$",
        r"## \1",
        text_out,
        flags=re.MULTILINE,
    )

    def _clean_impact_section(match: re.Match) -> str:
        header, body = match.group(1), match.group(2)

        # 1. Remove stray '*' / '**' lines
        cleaned_body = re.sub(
            r"^[ \t]*[*]{1,2}[ \t]*\r?$",
            "",
            body,
            flags=re.MULTILINE,
        )

        # 2. Remove empty bullet lines ('-', '*', '+') that have no text after them
        cleaned_body = re.sub(
            r"^[ \t]*[-*+][ \t]*\r?$",
            "",
            cleaned_body,
            flags=re.MULTILINE,
        )

        # 3. Convert inline 'Subheading: content' (not already a bullet) into subheading + single bullet
        cleaned_body = re.sub(
            r"^(?!\s*[-*]\s+)[ \t]*(?:\*\*)?(Dampak Aktual|Potensi Dampak(?:\s*\([^)]*\))?|Urgensi Penanganan)(?:\*\*)?\s*:\s*(.+)$",
            lambda m: (
                f"**{m.group(1).strip()}:**\n"
                f"- {re.sub(r'^\*\*|\*\*$', '', m.group(2).strip()).strip()}"
            ),
            cleaned_body,
            flags=re.MULTILINE,
        )

        # 4. Collapse 3+ newlines and clean accidental blank line between subheading and its bullet
        cleaned_body = re.sub(
            r"(\*\*[^*\n]+:\*\*)\s*\n\s*\n(\s*-\s+)",
            r"\1\n\2",
            cleaned_body,
        )
        cleaned_body = re.sub(r"\n{3,}", "\n\n", cleaned_body).strip()
        return f"{header}{cleaned_body}\n"

    text_out = re.sub(
        r"(##\s+Analisis Dampak\s*\n)(.*?)(?=\n##\s+|\Z)",
        _clean_impact_section,
        text_out,
        flags=re.DOTALL,
    )

    def _clean_incident_section(match: re.Match) -> str:
        header, body = match.group(1), match.group(2)
        lines = body.splitlines()
        cleaned_lines: list[str] = []
        in_main_indicators = False
        saw_indicator_bullet = False

        for line in lines:
            stripped = line.strip()
            if stripped.lower().startswith(
                "indikator teknis utama yang teridentifikasi"
            ):
                in_main_indicators = True
                saw_indicator_bullet = False
                cleaned_lines.append(line)
                continue

            if in_main_indicators:
                if re.match(r"^[-*]\s+", stripped):
                    saw_indicator_bullet = True
                    cleaned_lines.append(line)
                    continue
                if stripped == "" and saw_indicator_bullet:
                    in_main_indicators = False
                    cleaned_lines.append(line)
                    continue
                if stripped == "" and not saw_indicator_bullet:
                    cleaned_lines.append(line)
                    continue

            if not in_main_indicators and re.match(r"^[-*]\s+", stripped):
                item_text = re.sub(r"^[-*]\s+", "", stripped).strip()
                item_text = re.sub(r"^\*\*([^*]+)\*\*:\s*", r"\1: ", item_text)
                if item_text and item_text[-1] not in ".!?":
                    item_text += "."
                cleaned_lines.append(item_text)
            else:
                cleaned_lines.append(line)

        return f"{header}" + "\n".join(cleaned_lines)

    text_out = re.sub(
        r"(##\s+Analisis Insiden\s*\n)(.*?)(?=\n##\s+|\Z)",
        _clean_incident_section,
        text_out,
        flags=re.DOTALL,
    )

    return text_out

def _strip_mitre_paragraph_when_none(
    report: str,
    *,
    suppress_attack: bool = False,
) -> str:
    """Remove the 'Berdasarkan kerangka kerja MITRE ATT&CK...' narrative when no MITRE applies."""
    if not report:
        return report

    has_no_mitre = suppress_attack or bool(
        re.search(
            r"^\s*-\s*MITRE Framework:\s*Tidak ada MITRE ATT&CK",
            report,
            flags=re.IGNORECASE | re.MULTILINE,
        )
    )
    if not has_no_mitre:
        return report

    text_out = re.sub(
        r"(?:^|\n)[ \t]*Berdasarkan\s+(?:kerangka\s+kerja\s+)?MITRE(?:\s+ATT&CK)?,[^\n]*(?:\n|$)",
        "\n",
        report,
        flags=re.IGNORECASE,
    )
    return re.sub(r"\n{3,}", "\n\n", text_out).strip()


def _normalize_mitre_framework_line(
    report: str,
    candidates: list[dict],
    *,
    suppress_attack: bool = False,
) -> str:
    """Keep only ATT&CK IDs present in candidates and format them as 'ID – Name'."""
    if suppress_attack:
        updated = re.sub(
            r"^(\s*-\s*MITRE Framework:\s*).+$",
            r"\1Tidak ada MITRE ATT&CK yang dinilai relevan berdasarkan bukti alert.",
            report,
            flags=re.MULTILINE,
        )
        return _strip_mitre_paragraph_when_none(updated, suppress_attack=True)

    id_to_name = {
        str(c.get("external_id")).strip().upper(): str(c.get("name")).strip()
        for c in candidates
        if str(c.get("framework") or "").lower() == "attack"
        and c.get("external_id")
        and c.get("name")
    }

    def _rewrite_line(match: re.Match) -> str:
        prefix, body = match.group(1), match.group(2).strip()
        if "tidak ada mitre" in body.lower():
            return match.group(0)

        found_ids = re.findall(
            r"\b(?:T\d{4}(?:\.\d{3})?|AN\d+)\b", body, flags=re.IGNORECASE
        )
        if not found_ids:
            return match.group(0)

        seen = set()
        formatted = []
        for raw_id in found_ids:
            tech_id = raw_id.upper()
            if tech_id in seen or tech_id not in id_to_name:
                continue
            seen.add(tech_id)
            formatted.append(f"{tech_id} – {id_to_name[tech_id]}")

        if not formatted:
            return f"{prefix}Tidak ada MITRE ATT&CK yang dinilai relevan berdasarkan bukti alert."
        return f"{prefix}{', '.join(formatted)}"

    updated = re.sub(
        r"^(\s*-\s*MITRE Framework:\s*)(.+)$",
        _rewrite_line,
        report,
        flags=re.MULTILINE,
    )
    return _strip_mitre_paragraph_when_none(updated, suppress_attack=False)


def _is_vulnerability_only_alert(alert: dict) -> bool:
    """Return True when the alert is a vulnerability-detector finding without exploit logs."""
    original = _as_dict(alert.get("original")) or alert
    rule = _as_dict(original.get("rule"))
    data = _as_dict(original.get("data"))

    location = str(original.get("location") or alert.get("location") or "").lower()
    groups = [
        str(g).lower() for g in (rule.get("groups") or []) if isinstance(g, str)
    ]
    is_vuln_detector = (
        "vulnerability-detector" in location or "vulnerability-detector" in groups
    )
    if not is_vuln_detector:
        return False

    has_exploit_evidence = any(
        data.get(k)
        for k in (
            "srcip",
            "source_ip",
            "command",
            "command_line",
            "process",
            "url",
            "uri",
        )
    )
    return not has_exploit_evidence


def _filter_candidates_for_alert(alert: dict, candidates: list[dict]) -> list[dict]:
    """Suppress ungrounded ATT&CK sub-techniques on vulnerability-only alerts."""
    if not _is_vulnerability_only_alert(alert):
        return candidates

    filtered = []
    for item in candidates:
        fw = str(item.get("framework") or "").lower()
        ext_id = str(item.get("external_id") or "").strip().upper()
        if fw == "attack" and "." in ext_id:
            continue
        filtered.append(item)
    return filtered


def generate_report(
    base_url,
    model,
    alert,
    candidates,
    *,
    unload_after=False,
    num_predict=DEFAULT_NUM_PREDICT,
    cached_behavior=None,
    return_behavior=False,
):
    """Generate an incident report using promptsid.md."""

    print(f"\n[REPORT] Model: {model}")
    print(f"[REPORT] Retrieved candidates: {len(candidates)}")
    for idx, cand in enumerate(candidates, start=1):
        fw = str(cand.get("framework") or "unknown").upper()
        ext_id = cand.get("external_id") or "-"
        name = cand.get("name") or "-"
        score = cand.get("score")
        score_str = f" (score={score:.3f})" if isinstance(score, (int, float)) else ""
        if fw == "D3FEND" and cand.get("attack_ids"):
            linked = ", ".join(cand["attack_ids"])
            print(f"  [{idx}] {fw} {ext_id}: {name} -> [{linked}]{score_str}")
        else:
            print(f"  [{idx}] {fw} {ext_id}: {name}{score_str}")

    suppress_attack = _is_vulnerability_only_alert(alert)
    filtered_candidates = _filter_candidates_for_alert(alert, candidates)

    fakta = _build_fakta_from_alert(alert)
    context = {
        "raw_alert": _clean_alert_context(alert),
        "retrieved_candidates": _compact_candidates(filtered_candidates),
    }
    if fakta:
        context["fakta"] = fakta

    system_prompt = load_rag_system_prompt()
    user_payload = json.dumps(context, ensure_ascii=False, indent=2)

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_payload},
    ]

    raw_content, result = _ollama_chat(
        base_url=base_url,
        model=model,
        messages=messages,
        num_predict=num_predict,
        unload_after=unload_after,
    )

    if return_behavior:
        report_text, behavior_analysis = _parse_behavior_response(raw_content)
        report_text = _sanitize_report_text(report_text)
        report_text = _normalize_mitre_framework_line(
            report_text,
            filtered_candidates,
            suppress_attack=suppress_attack,
        )
        report_text = _strip_mitre_paragraph_when_none(
            report_text,
            suppress_attack=suppress_attack,
        )
        return report_text, behavior_analysis, result

    report_text = _sanitize_report_text(raw_content)
    report_text = _normalize_mitre_framework_line(
        report_text,
        filtered_candidates,
        suppress_attack=suppress_attack,
    )
    report_text = _strip_mitre_paragraph_when_none(
        report_text,
        suppress_attack=suppress_attack,
    )
    return report_text, result
