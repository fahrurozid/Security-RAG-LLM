import json
import re
import subprocess
import sys
from collections import Counter
from scripts.search_knowledge import search_knowledge as search_knowledge_db

import httpx
from sqlalchemy import create_engine, text, bindparam
from pgvector.sqlalchemy import Vector

from app.config import (
    ROOT,
    DATABASE_URL,
    EMBEDDING_MODEL,
    EMBEDDING_BASE_URL,
    STOPWORDS,
    RELATIONSHIP_WEIGHTS,
    DATA_TYPE_WEIGHTS,
)


def _extract_framework_ids(alert_text: str, groups: list[str]) -> list[str]:
    """Extract supported MITRE framework IDs, including Wazuh mitre_* groups."""

    patterns = (
        r"\bT\d{4}(?:\.\d{3})?\b",
        r"\bS\d{4}\b",
        r"\bG\d{4}\b",
        r"\bM\d{4}\b",
        r"\bDET\d{4}\b",
        r"\bAN\d{4}\b",
        r"\bD3-[A-Z0-9]+(?:-[A-Z0-9]+)*\b",
    )

    found = set()

    for pattern in patterns:
        found.update(re.findall(pattern, alert_text, flags=re.IGNORECASE))

    # Wazuh commonly stores ATT&CK IDs as group names, e.g. mitre_t1003.
    # Also accept mitre_t1003_001 and normalize it to T1003.001.
    group_pattern = re.compile(
        r"^mitre[_-](T\d{4}(?:[_\.]\d{3})?)$",
        flags=re.IGNORECASE,
    )

    for group in groups:
        match = group_pattern.match(str(group).strip())
        if match:
            framework_id = match.group(1).upper().replace("_", ".")
            found.add(framework_id)

    return sorted(found)


def _as_dict(value):
    """Return a dictionary from a dictionary or JSON object string."""
    if isinstance(value, dict):
        return value

    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}

    return {}


def _clean(value):
    """Convert a scalar value into clean text."""
    if value is None or isinstance(value, (dict, list)):
        return None

    value = str(value).strip()
    return value or None


def _walk(obj):
    """Walk nested dictionaries and lists without assuming alert structure."""
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from _walk(value)

    elif isinstance(obj, list):
        for value in obj:
            yield from _walk(value)


def _first_value(objects, aliases):
    """Find the first non-empty value matching a semantic field alias."""
    for obj in objects:
        for key, value in obj.items():
            if key.lower() in aliases:
                value = _clean(value)
                if value:
                    return value

    return None


def parse_alert(alert: dict) -> dict:
    """Normalize heterogeneous Wazuh alerts into common evidence fields."""

    original = _as_dict(alert.get("original"))

    if not original:
        original = alert

    rule = _as_dict(original.get("rule"))
    data = _as_dict(original.get("data"))

    # Include structured data and parsed JSON logs when available.
    full_log = original.get("full_log")
    log_data = _as_dict(full_log)

    sources = [original, data, log_data]
    objects = [item for source in sources for item in _walk(source)]

    groups = rule.get("groups") or []
    if not isinstance(groups, list):
        groups = [groups]

    enrichment = _as_dict(data.get("enrichment"))
    if not enrichment:
        enrichment = _as_dict(original.get("enrichment"))

    mitre_attack = enrichment.get("mitre_attack") or []

    mitre_text = " ".join(
        str(item.get("technique_id", ""))
        for item in mitre_attack
        if isinstance(item, dict)
    )

    rule_mitre = _as_dict(rule.get("mitre"))
    rule_mitre_ids = rule_mitre.get("id") or []
    if not isinstance(rule_mitre_ids, list):
        rule_mitre_ids = [rule_mitre_ids]
    rule_mitre_text = " ".join(str(x) for x in rule_mitre_ids if x)

    # Extract explicitly supplied framework IDs (Wazuh rule.mitre.id, groups, enrichment).
    framework_ids = _extract_framework_ids(
        f"{mitre_text} {rule_mitre_text}",
        [str(group) for group in groups],
    )

    # Also inspect explicit framework IDs in alert metadata.
    metadata_text = " ".join(
        str(value)
        for obj in objects
        for key, value in obj.items()
        if key.lower()
        in {
            "mitre_id",
            "technique_id",
            "external_id",
        }
        and isinstance(value, str)
    )

    framework_ids = sorted(
        set(framework_ids) | set(_extract_framework_ids(metadata_text, []))
    )

    # Common semantic fields, independent of alert type.
    process = _first_value(
        objects,
        {
            "processname",
            "process_name",
            "process",
            "processdisplayname",
            "process_name_original",
        },
    )

    executable = _first_value(
        objects,
        {
            "newprocessname",
            "executable",
            "image",
            "process_path",
            "file_path",
            "filepath",
            "filename",
            "file_name",
        },
    )

    parent_process = _first_value(
        objects,
        {
            "parentprocessname",
            "parent_process",
            "parentimage",
            "parent_process_name",
        },
    )

    command = _first_value(
        objects,
        {
            "commandline",
            "command_line",
            "cmdline",
            "command",
            "processcommandline",
            "process_command_line",
        },
    )

    platform = _first_value(
        objects,
        {"platform", "os_platform", "operating_system"},
    )

    architecture = _first_value(
        objects,
        {"architecture", "os_arch"},
    )

    decoder = original.get("decoder")

    if isinstance(decoder, dict):
        service = _clean(decoder.get("name"))
    else:
        service = _clean(decoder)

    if not service:
        service = _first_value(
            objects,
            {"service", "service_name", "decoder_name"},
        )

    # Extract account and network evidence.
    account = _first_value(
        objects,
        {
            "dstuser",
            "srcuser",
            "username",
            "user",
            "account",
            "account_name",
            "targetuser",
            "subjectusername",
        },
    )

    source_ip = _first_value(
        objects,
        {
            "srcip",
            "sourceip",
            "source_ip",
            "clientip",
            "client_ip",
        },
    )

    destination_ip = _first_value(
        objects,
        {
            "dstip",
            "destinationip",
            "destination_ip",
            "serverip",
            "server_ip",
        },
    )

    destination_host = _first_value(
        objects,
        {
            "dsthost",
            "destinationhost",
            "destination_host",
            "dhost",
        },
    )

    # Collect generic activity and operation evidence.
    activity_aliases = {
        "event_type",
        "event_action",
        "activity",
        "operation",
        "action",
        "object_type",
        "resource",
        "cs_event_type",
        "tactic",
        "technique",
        "outcome",
        "authentication_method",
        "authentication_type",
        "protocol",
    }

    activities = []
    seen = set()

    for obj in objects:
        for key, value in obj.items():
            if key.lower() not in activity_aliases:
                continue

            value = _clean(value)

            if value and value not in seen:
                activities.append(value)
                seen.add(value)

    # Preserve the rule description as the primary alert explanation.
    description = _clean(rule.get("description"))

    if not description:
        description = _first_value(
            objects,
            {"description", "message", "event_description"},
        )

    # Preserve uncertainty when explicitly supplied.
    limitation = _first_value(
        objects,
        {"limitation", "limitations", "uncertainty"},
    )

    full_log = original.get("full_log")

    if isinstance(full_log, str):
        full_log = " ".join(full_log.split())
    else:
        full_log = None

    return {
        "event": description,
        "platform": platform,
        "architecture": architecture,
        "service": service,
        "process": process,
        "executable": executable,
        "parent_process": parent_process,
        "command": command,
        "activity": activities,
        "framework_ids": framework_ids,
        "limitation": limitation,
        "account": account,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_host": destination_host,
    }


def build_retrieval_query(alert: dict) -> str:
    """Build compact semantic retrieval text from normalized alert evidence."""

    evidence = parse_alert(alert)
    parts = []

    # The alert description is the primary semantic context.
    if evidence["event"]:
        parts.append(f"Alert description: {evidence['event']}")

    # Include only useful supporting evidence.
    fields = (
        ("Platform", "platform"),
        ("Architecture", "architecture"),
        ("Service", "service"),
        ("Process", "process"),
        ("Executable", "executable"),
        ("Parent process", "parent_process"),
        ("Command", "command"),
    )

    for label, key in fields:
        value = evidence.get(key)
        if value:
            parts.append(f"{label}: {value}")

    for activity in evidence["activity"]:
        parts.append(f"Observed activity: {activity}")

    # Explicit framework metadata is kept separate from observed evidence.
    if evidence["framework_ids"]:
        parts.append("Provided MITRE IDs: " + ", ".join(evidence["framework_ids"]))

    if evidence["limitation"]:
        parts.append(f"Evidence limitation: {evidence['limitation']}")

    if evidence.get("log"):
        parts.append(f"Original log evidence: {evidence['log']}")

    return "\n".join(parts)


def search_attack_knowledge(
    query: str,
    technique_k: int = 3,
    analytic_k: int = 2,
) -> dict:
    """Retrieve ATT&CK techniques and analytics using one embedding."""

    embedding = embed_alert_context(query)

    engine = create_engine(DATABASE_URL)

    try:
        with engine.connect() as conn:
            techniques = search_knowledge_db(
                conn=conn,
                query=query,
                query_embedding=embedding,
                framework="attack",
                data_type="attack-pattern",
                top_k=technique_k,
                mode="hybrid",
            )

            analytics = search_knowledge_db(
                conn=conn,
                query=query,
                query_embedding=embedding,
                framework="attack",
                data_type="x-mitre-analytic",
                top_k=analytic_k,
                mode="hybrid",
            )

    finally:
        engine.dispose()

    return {
        "techniques": techniques,
        "analytics": analytics,
    }


def _text_for_scoring(item: dict) -> str:
    """Build searchable text from a knowledge item."""

    fields = [
        item.get("id", ""),
        item.get("name", ""),
        item.get("data_type", ""),
        item.get("description", ""),
        item.get("relationship", ""),
    ]

    return " ".join(str(value) for value in fields if value)


def _tokenize(value: str) -> list[str]:
    """Normalize text into meaningful tokens."""

    tokens = re.findall(
        r"[a-zA-Z][a-zA-Z0-9_.-]*",
        value.lower(),
    )

    return [token for token in tokens if len(token) > 1 and token not in STOPWORDS]


def _score_candidate(
    item: dict,
    query_tokens: list[str],
    framework: str,
    alert_ids=None,
) -> tuple[float, list[str]]:
    """Calculate lexical relevance and available ranking signals."""

    candidate_text = _text_for_scoring(item)
    candidate_tokens = _tokenize(candidate_text)

    query_counts = Counter(query_tokens)
    candidate_counts = Counter(candidate_tokens)

    overlap = set(query_counts) & set(candidate_counts)

    lexical_score = sum(
        min(query_counts[token], 3) * min(candidate_counts[token], 2)
        for token in overlap
    )

    query_vocabulary = set(query_tokens)

    coverage = len(overlap) / len(query_vocabulary) if query_vocabulary else 0.0

    score = lexical_score + coverage * 5.0
    reasons = []

    if overlap:
        reasons.append("lexical overlap: " + ", ".join(sorted(overlap)[:12]))

    alert_ids = set(alert_ids or [])
    candidate_id = str(item.get("id", ""))

    if framework == "attack" and candidate_id in alert_ids:
        score += 5.0
        reasons.append("exact alert ATT&CK technique match (+5.0)")

    relationship = str(item.get("relationship", "")).lower()

    if framework == "attack" and relationship in RELATIONSHIP_WEIGHTS:
        bonus = RELATIONSHIP_WEIGHTS[relationship]
        score += bonus
        reasons.append(f"ATT&CK relationship '{relationship}' (+{bonus})")

    data_type = str(item.get("data_type", "")).lower()

    if framework == "attack" and data_type in DATA_TYPE_WEIGHTS:
        bonus = DATA_TYPE_WEIGHTS[data_type]
        score += bonus
        reasons.append(f"evidence type '{data_type}' (+{bonus})")

    return score, reasons


def embed_alert_context(query: str) -> list[float]:
    """Generate a query embedding using local Ollama."""

    payload = {
        "model": EMBEDDING_MODEL,
        "input": [f"search_query: {query}"],
    }

    response = httpx.post(
        f"{EMBEDDING_BASE_URL}/api/embed",
        json=payload,
        timeout=120.0,
    )

    response.raise_for_status()

    embeddings = response.json().get("embeddings", [])

    if not embeddings:
        raise RuntimeError("Ollama returned no query embedding.")

    embedding = embeddings[0]

    if len(embedding) != 768:
        raise ValueError(f"Expected 768 dimensions, received {len(embedding)}.")

    return embedding


def fetch_candidate_similarities(
    candidates: list[dict],
    query_embedding: list[float],
) -> dict[tuple[str, str], float]:
    """Find stored embedding similarities for candidates."""

    attack_ids = sorted(
        {
            item["id"]
            for item in candidates
            if item.get("id") and item.get("framework", "attack") == "attack"
        }
    )

    d3fend_stix_ids = sorted(
        {
            item["id"]
            for item in candidates
            if item.get("id") and item.get("framework") == "d3fend"
        }
    )

    if not attack_ids and not d3fend_stix_ids:
        return {}

    sql = text("""
        SELECT
            k.framework,
            CASE
                WHEN k.framework = 'd3fend'
                    THEN k.stix_id
                ELSE k.external_id
            END AS candidate_id,
            1 - (e.embedding <=> :query_embedding) AS similarity

        FROM knowledge_items AS k

        JOIN knowledge_embeddings AS e
          ON e.knowledge_item_id = k.id

        WHERE e.model = :model
          AND (
                (
                    k.framework = 'attack'
                    AND k.external_id = ANY(:attack_ids)
                )
             OR (
                    k.framework = 'd3fend'
                    AND k.stix_id = ANY(:d3fend_stix_ids)
                )
          )
    """).bindparams(
        bindparam(
            "query_embedding",
            type_=Vector(768),
        )
    )

    engine = create_engine(DATABASE_URL)

    try:
        with engine.connect() as conn:
            rows = (
                conn.execute(
                    sql,
                    {
                        "query_embedding": query_embedding,
                        "model": EMBEDDING_MODEL,
                        "attack_ids": attack_ids,
                        "d3fend_stix_ids": d3fend_stix_ids,
                    },
                )
                .mappings()
                .all()
            )
    finally:
        engine.dispose()

    return {
        (row["framework"], row["candidate_id"]): float(row["similarity"])
        for row in rows
    }


def rank_d3fend(
    query: str,
    attack_results: list[dict],
    candidates: list[dict],
    top_k: int = 3,
) -> list[dict]:
    """Rank mapped D3FEND candidates by semantic and lexical relevance."""

    if not candidates:
        return []

    context = (
        query
        + "\n"
        + "\n".join(
            f"{item.get('external_id', '')} "
            f"{item.get('name', '')} "
            f"{item.get('description', '')}"
            for item in attack_results
        )
    )

    tokens = _tokenize(context)

    embedding = embed_alert_context(context)

    similarities = fetch_candidate_similarities(
        candidates,
        embedding,
    )

    ranked = []

    for item in candidates:
        similarity = similarities.get(("d3fend", item.get("id")))

        lexical, reasons = _score_candidate(
            item,
            tokens,
            "d3fend",
        )

        lexical_normalized = lexical / (lexical + 10.0) if lexical > 0 else 0.0

        semantic = max(0.0, min(1.0, similarity)) if similarity is not None else 0.0

        score = (
            0.70 * semantic + 0.30 * lexical_normalized
            if similarity is not None
            else 0.30 * lexical_normalized
        )

        if similarity is None:
            reasons.append("semantic similarity unavailable")
        else:
            reasons.append(f"semantic similarity: {semantic:.4f}")

        ranked.append(
            {
                **item,
                "semantic_similarity": (
                    round(semantic, 4) if similarity is not None else None
                ),
                "lexical_score": round(lexical, 4),
                "relevance_score": round(score, 4),
                "ranking_reasons": reasons,
            }
        )

    ranked.sort(
        key=lambda item: (
            -item["relevance_score"],
            str(item.get("id", "")),
        )
    )

    return [item for item in ranked if item["relevance_score"] > 0][:top_k]


def get_triage_playbook(category: str) -> dict | None:
    """Fetch the behavioral triage playbook for a given category from knowledge_items."""
    if not category:
        return None
    engine = create_engine(DATABASE_URL)
    sql = text(
        """
        SELECT id, framework, external_id, stix_id, name, description, data_type, source_version
        FROM knowledge_items
        WHERE framework = 'triage_playbook' AND data_type = :category
        LIMIT 1
        """
    )
    with engine.connect() as conn:
        row = conn.execute(sql, {"category": category}).mappings().first()
    if not row:
        return None
    return {
        "id": row["id"],
        "framework": row["framework"],
        "external_id": row["external_id"],
        "stix_id": row["stix_id"],
        "name": row["name"],
        "description": row["description"],
        "data_type": row["data_type"],
        "source_version": row["source_version"],
    }
