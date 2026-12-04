import json
import re
import urllib.error
import urllib.request

from app.prompts.loader import load_rag_system_prompt


def _ollama_chat(
    base_url: str,
    model: str,
    messages: list[dict],
    *,
    temperature: float = 0.0,
    num_ctx: int = 11114,
    num_predict: int = 11500,
    think: str = "low",
    unload_after: bool = False,
) -> tuple[str, dict]:
    """Send one report-generation request to Ollama."""

    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": think,
        "options": {
            "temperature": temperature,
            "seed": 42,
            "num_ctx": num_ctx,
            "num_predict": num_predict,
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


def _compact_candidates(candidates: list[dict], desc_limit: int = 400) -> list[dict]:
    """Keep retrieved knowledge concise before sending it to the LLM."""

    compact = []

    for item in candidates:
        desc = (item.get("description") or "").strip()
        fw = str(item.get("framework") or "").lower()
        limit = 1200 if fw in {"triage_evidence", "triage_playbook", "triage_decision", "triage_precedent"} else desc_limit
        if len(desc) > limit:
            desc = desc[:limit].rstrip() + "..."

        entry = {
            "framework": item.get("framework"),
            "external_id": item.get("external_id"),
            "name": item.get("name"),
            "data_type": item.get("data_type"),
            "description": desc,
        }

        if item.get("framework") == "d3fend":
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
    """Remove duplicate Windows boilerplate and rule candidates to save prompt tokens."""

    context = dict(alert)
    original = _as_dict(context.get("original"))

    if original:
        rule = _as_dict(original.get("rule"))
        rule.pop("candidates", None)
        original["rule"] = rule

        # Windows EventChannel already has structured data.win.eventdata;
        # drop the duplicate human-readable 'message' and redundant JSON 'full_log'.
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
            text = item.strip()
        elif isinstance(item, dict):
            text = (
                item.get("description") or item.get("name") or item.get("summary") or ""
            )
            text = str(text).strip()
        else:
            continue

        if text:
            result.append(text)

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


def _normalize_mitre_framework_line(report: str, candidates: list[dict]) -> str:
    """Keep only ATT&CK IDs present in candidates and format them as 'ID – Name'."""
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

        found_ids = re.findall(r"\b(?:T\d{4}(?:\.\d{3})?|AN\d+)\b", body, flags=re.IGNORECASE)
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

    return re.sub(
        r"^(\s*-\s*MITRE Framework:\s*)(.+)$",
        _rewrite_line,
        report,
        flags=re.MULTILINE,
    )


def generate_report(
    base_url,
    model,
    alert,
    candidates,
    *,
    unload_after=False,
    num_predict=11500,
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

    context = {
        "raw_alert": _clean_alert_context(alert),
        "retrieved_candidates": _compact_candidates(candidates),
    }

    if not return_behavior:
        messages = [
            {
                "role": "system",
                "content": load_rag_system_prompt(),
            },
            {
                "role": "user",
                "content": (
                    "Analisis raw alert dan retrieved knowledge berikut, lalu buat laporan insiden "
                    "dalam Bahasa Indonesia sesuai format wajib pada system prompt (dimulai dari "
                    "## Klasifikasi Triage sebelum ## Informasi Insiden).\n\n"
                    "INPUT DATA:\n" + json.dumps(context, ensure_ascii=False)
                ),
            },
        ]

        content, response = _ollama_chat(
            base_url=base_url,
            model=model,
            messages=messages,
            temperature=0.0,
            num_ctx=11114,
            num_predict=num_predict,
            think="low",
            unload_after=unload_after,
        )

        metadata = {
            "model": model,
            "prompt_eval_count": response.get("prompt_eval_count"),
            "eval_count": response.get("eval_count"),
            "done_reason": response.get("done_reason"),
            "total_duration_seconds": response.get("total_duration", 0) / 1_000_000_000,
            "load_duration_seconds": response.get("load_duration", 0) / 1_000_000_000,
            "prompt_eval_duration_seconds": response.get("prompt_eval_duration", 0)
            / 1_000_000_000,
            "eval_duration_seconds": response.get("eval_duration", 0) / 1_000_000_000,
        }

        content = _normalize_mitre_framework_line(content, candidates)
        return content, metadata

    if cached_behavior is not None:
        context["cached_behavior_analysis"] = cached_behavior

    messages = [
        {
            "role": "system",
            "content": load_rag_system_prompt(),
        },
        {
            "role": "user",
            "content": "INPUT DATA:\n" + json.dumps(context, ensure_ascii=False),
        },
    ]

    content, response = _ollama_chat(
        base_url=base_url,
        model=model,
        messages=messages,
        temperature=0.0,
        num_ctx=11114,
        num_predict=num_predict,
        think="low",
        unload_after=unload_after,
    )

    report, behavior_analysis = _parse_behavior_response(content)

    metadata = {
        "model": model,
        "prompt_eval_count": response.get("prompt_eval_count"),
        "eval_count": response.get("eval_count"),
        "done_reason": response.get("done_reason"),
        "total_duration_seconds": response.get("total_duration", 0) / 1_000_000_000,
        "load_duration_seconds": response.get("load_duration", 0) / 1_000_000_000,
        "prompt_eval_duration_seconds": response.get("prompt_eval_duration", 0)
        / 1_000_000_000,
        "eval_duration_seconds": response.get("eval_duration", 0) / 1_000_000_000,
    }

    report = _normalize_mitre_framework_line(report, candidates)
    return report, metadata, behavior_analysis
