import argparse
import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

from app.cache import (
    behavioral_fingerprint,
    get_cached_report,
    hydrate_report,
    save_cached_report,
    templatize_report,
)
from app.config import ROOT, DEFAULT_BASE_URL, LLM_MODEL, AVAILABLE_MODELS
from app.feedback import search_triage_precedents
from app.graph_retriever import retrieve_d3fend_mappings
from app.report_generator import generate_report
from app.retriever import (
    build_retrieval_query,
    get_triage_playbook,
    search_attack_knowledge,
)
from app.timing import measure
from app.triage import TriageDecision, evaluate_alert_triage

load_dotenv()

logger = logging.getLogger("cyber-rag-pipeline")

_ISO_TS_RX = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)

_PLAYBOOK_ENRICH_FIELDS = (
    "Name",
    "Log Sources to Investigate",
    "Key Indicators",
    "Decision for Escalation",
    "Containment and Further Analysis",
)

_PLAYBOOK_ENGINE = None


def _get_playbook_engine():
    global _PLAYBOOK_ENGINE
    if _PLAYBOOK_ENGINE is not None:
        return _PLAYBOOK_ENGINE
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        return None
    _PLAYBOOK_ENGINE = create_engine(db_url)
    return _PLAYBOOK_ENGINE


def _normalize_mitre_token(token: str) -> str:
    t = token.strip().upper()
    m7 = re.fullmatch(r"T(\d{4})(\d{3})", t)
    if m7:
        return f"T{m7.group(1)}.{m7.group(2)}"
    m_dot = re.fullmatch(r"T(\d{4})\.(\d{3})", t)
    if m_dot:
        return f"T{m_dot.group(1)}.{m_dot.group(2)}"
    m4 = re.fullmatch(r"T(\d{4})", t)
    if m4:
        return f"T{m4.group(1)}"
    return t


def _extract_alert_mitre_ids(alert: dict) -> list[str]:
    found: set[str] = set()
    raw_blob = json.dumps(alert, ensure_ascii=False, default=str)
    for m in re.findall(r"\bT\d{4}(?:\.\d{3}|\d{3})?\b", raw_blob, flags=re.IGNORECASE):
        found.add(_normalize_mitre_token(m))
    return sorted(found)


def _strip_frontmatter_and_boilerplate(text_content: str) -> str:
    cleaned = (text_content or "").lstrip("\ufeff").strip()
    frontmatter_rx = re.compile(r"^---\s*\n.*?\n---\s*(?:\n+|$)", flags=re.DOTALL)
    while True:
        updated = frontmatter_rx.sub("", cleaned, count=1).lstrip()
        if updated == cleaned:
            break
        cleaned = updated

    boilerplate_rx = re.compile(
        r"\n+##\s+(?:Attack Narrative|Indicator Patterns|Investigation Checklist|Containment Actions|Historical Context)\b",
        flags=re.IGNORECASE,
    )
    match = boilerplate_rx.search(cleaned)
    if match:
        cleaned = cleaned[: match.start()].strip()

    return cleaned


def _parse_playbook_table(content: str) -> dict[str, str]:
    """Extract structured column values from a playbook markdown table."""
    fields: dict[str, str] = {}
    cleaned = _strip_frontmatter_and_boilerplate(content)
    if not cleaned:
        return fields

    heading_m = re.search(r"^(#\s+.+)$", cleaned, flags=re.MULTILINE)
    if heading_m:
        fields["Heading"] = heading_m.group(1).strip()

    for line in cleaned.splitlines():
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 2:
            continue
        col, val = cells[0], "|".join(cells[1:]).strip()
        if not col or col.lower() in {"column name", "---"} or set(col) <= {"-", ":"}:
            continue
        fields[col] = re.sub(r"<br\s*/?>", "\n", val, flags=re.IGNORECASE).strip()

    return fields


def _format_playbook_context(
    parsed: dict[str, str],
    fallback_title: str,
    fallback_tactic: str,
    fallback_raw: str,
) -> str:
    tactic = parsed.get("MITRE Tactic") or fallback_tactic or ""
    parts: list[str] = []
    if tactic:
        parts.append(f"MITRE Tactic: {tactic}")
    for key in _PLAYBOOK_ENRICH_FIELDS:
        val = parsed.get(key) or (fallback_title if key == "Name" else "")
        if val:
            parts.append(f"{key}: {val}")
    return "\n\n".join(parts) if parts else _strip_frontmatter_and_boilerplate(fallback_raw)


def _embed_query_nomic(query_text: str) -> list[float]:
    ollama_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
    model = os.environ.get("OLLAMA_EMBED_MODEL", "nomic-embed-text:latest")
    payload = json.dumps({"model": model, "prompt": query_text}).encode("utf-8")
    req = Request(
        f"{ollama_url.rstrip('/')}/api/embeddings",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    emb = data.get("embedding")
    if not isinstance(emb, list) or not emb:
        raise RuntimeError(f"Empty embedding from {model}")
    return emb


def _split_mitre_tiers(mitre_ids: list[str] | None) -> tuple[set[str], set[str]]:
    exact_ids: set[str] = set()
    parent_ids: set[str] = set()
    for raw in mitre_ids or []:
        if not raw or not str(raw).strip():
            continue
        norm = _normalize_mitre_token(str(raw))
        exact_ids.add(norm)
        parent = norm.split(".", 1)[0]
        parent_ids.add(parent)
    return exact_ids, parent_ids


def _build_playbook_item(row, sim_score: float, match_tier: int, final_score: float) -> dict:
    raw_content = row["content"] or ""
    parsed = _parse_playbook_table(raw_content)
    pb_name = parsed.get("Name") or row["title"]
    pb_tactic = parsed.get("MITRE Tactic") or row["category"] or "General SOC Playbook"
    enriched_desc = _format_playbook_context(
        parsed=parsed,
        fallback_title=pb_name,
        fallback_tactic=pb_tactic,
        fallback_raw=raw_content,
    )
    return {
        "id": row["slug"],
        "framework": "playbook",
        "external_id": row["slug"],
        "name": pb_name,
        "data_type": "attack-playbook",
        "category": pb_tactic,
        "priority": row["priority"],
        "mitre_ids": row["mitre_ids"],
        "mitre_tactic": pb_tactic,
        "log_sources_to_investigate": parsed.get("Log Sources to Investigate", ""),
        "key_indicators": parsed.get("Key Indicators", ""),
        "decision_for_escalation": parsed.get("Decision for Escalation", ""),
        "containment_and_further_analysis": parsed.get("Containment and Further Analysis", ""),
        "description": enriched_desc,
        "score": round(final_score, 4),
        "_match_tier": match_tier,
        "_sim_score": round(sim_score, 4),
    }


def retrieve_playbooks(
    engine,
    query_text: str,
    mitre_ids: list[str] | None = None,
    top_k: int = 2,
) -> list[dict]:
    if engine is None or top_k <= 0:
        return []

    vec = _embed_query_nomic(query_text)
    vec_literal = "[" + ",".join(f"{x:.8f}" for x in vec) + "]"
    exact_ids, parent_ids = _split_mitre_tiers(mitre_ids)

    candidates_by_slug: dict[str, dict] = {}

    with engine.connect() as conn:
        if parent_ids:
            patterns = [f"%{pid}%" for pid in sorted(parent_ids)]
            mitre_sql = text("""
                SELECT
                    slug,
                    title,
                    category,
                    priority,
                    mitre_ids,
                    content,
                    1 - (embedding <=> CAST(:qvec AS vector)) AS sim_score
                FROM attack_playbooks
                WHERE embedding IS NOT NULL
                  AND mitre_ids IS NOT NULL
                  AND mitre_ids <> ''
                  AND mitre_ids ILIKE ANY(:patterns)
                ORDER BY embedding <=> CAST(:qvec AS vector)
                LIMIT :mitre_limit
            """)
            mitre_rows = (
                conn.execute(
                    mitre_sql,
                    {
                        "qvec": vec_literal,
                        "patterns": patterns,
                        "mitre_limit": max(top_k * 4, 12),
                    },
                )
                .mappings()
                .all()
            )

            for r in mitre_rows:
                pb_ids = {
                    _normalize_mitre_token(p)
                    for p in (r["mitre_ids"] or "").split(",")
                    if p.strip()
                }
                pb_parents = {pid.split(".", 1)[0] for pid in pb_ids}
                sim = float(r["sim_score"] or 0.0)

                if pb_ids & exact_ids:
                    tier = 2
                    score = 2.0 + sim
                elif pb_parents & parent_ids:
                    tier = 1
                    score = 1.0 + sim
                else:
                    tier = 0
                    score = sim

                candidates_by_slug[r["slug"]] = _build_playbook_item(r, sim, tier, score)

        vec_sql = text("""
            SELECT
                slug,
                title,
                category,
                priority,
                mitre_ids,
                content,
                1 - (embedding <=> CAST(:qvec AS vector)) AS sim_score
            FROM attack_playbooks
            WHERE embedding IS NOT NULL
            ORDER BY embedding <=> CAST(:qvec AS vector)
            LIMIT :fetch_k
        """)
        vec_rows = (
            conn.execute(vec_sql, {"qvec": vec_literal, "fetch_k": max(top_k * 3, 6)})
            .mappings()
            .all()
        )

        for r in vec_rows:
            if r["slug"] in candidates_by_slug:
                continue
            sim = float(r["sim_score"] or 0.0)
            candidates_by_slug[r["slug"]] = _build_playbook_item(r, sim, match_tier=0, final_score=sim)

    ranked = sorted(
        candidates_by_slug.values(),
        key=lambda x: (x["_match_tier"], x["score"]),
        reverse=True,
    )

    results: list[dict] = []
    for item in ranked[:top_k]:
        cleaned_item = {k: v for k, v in item.items() if not k.startswith("_")}
        results.append(cleaned_item)
    return results


def _to_readable_timestamp(ts_str: str, tz_name: str = "Asia/Jakarta") -> str:
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    cleaned = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", cleaned)
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    local_dt = dt.astimezone(ZoneInfo(tz_name))
    return local_dt.strftime("%Y-%m-%d %H:%M:%S WIB")


def _format_report_timestamps(report: str, tz_name: str = "Asia/Jakarta") -> str:
    if not report:
        return report

    normalized = report.replace("\u2011", "-")

    def _replace_match(match: re.Match) -> str:
        raw_ts = match.group(0)
        try:
            return _to_readable_timestamp(raw_ts, tz_name=tz_name)
        except ValueError:
            return raw_ts

    def _replace_line(match: re.Match) -> str:
        prefix, val = match.group(1), match.group(2)
        converted_val = _ISO_TS_RX.sub(_replace_match, val)
        return f"{prefix}{converted_val}"

    return re.sub(
        r"(-\s*Tanggal\s*&\s*Waktu(?:\s+Kejadian)?:\s*)([^\n]+)",
        _replace_line,
        normalized,
        flags=re.IGNORECASE,
    )


def _sync_triage_with_report(decision: TriageDecision, report: str) -> dict:
    data = decision.to_dict()
    limit_verdicts = {
        "escalated to incident": "Escalated to Incident",
        "true positive without impact": "True Positive without Impact",
        "false positive": "False Positive",
        "benign activity": "Benign Activity",
    }
    m_v = re.search(
        r"Verdict:\s*\*{0,2}(Escalated to Incident|True Positive without Impact|False Positive|Benign Activity)\*{0,2}",
        report,
        re.IGNORECASE,
    )
    if m_v:
        data["verdict"] = limit_verdicts[m_v.group(1).strip().lower()]
        data["source"] = "llm_verdict_rationale"
    return data


def retrieve_evidence(
    alert_input: Path | dict,
    top_k: int = 3,
    triage_decision: TriageDecision | None = None,
    playbook_k: int = 2,
) -> dict:
    """Retrieve ATT&CK techniques, analytics, mapped D3FEND, and attack playbooks."""

    with measure("Alert loading"):
        if isinstance(alert_input, Path):
            alert = json.loads(alert_input.read_text(encoding="utf-8"))
        elif isinstance(alert_input, dict):
            alert = alert_input
        else:
            raise TypeError("alert_input must be a Path or dict")

    with measure("Query construction"):
        query = build_retrieval_query(alert)
        alert_mitre_ids = _extract_alert_mitre_ids(alert)

    with measure("PostgreSQL ATT&CK retrieval"):
        attack = search_attack_knowledge(
            query,
            technique_k=top_k,
            analytic_k=2,
        )

        technique_results = attack["techniques"]
        analytic_results = attack["analytics"]

    technique_ids = [
        item["external_id"] for item in technique_results if item.get("external_id")
    ]
    combined_mitre_ids = sorted(set(technique_ids) | set(alert_mitre_ids))

    with measure("Neo4j D3FEND retrieval"):
        mapped = retrieve_d3fend_mappings(technique_ids)

    d3fend_results = [
        {
            "id": item.get("stix_id") or item.get("external_id"),
            "framework": "d3fend",
            "external_id": item.get("external_id") or item.get("stix_id"),
            "name": item.get("name"),
            "description": item.get("description"),
            "data_type": item.get("data_type"),
            "source_version": None,
            "stix_id": item.get("stix_id"),
            "attack_ids": item.get("attack_ids", []),
            "mappings": item.get("mappings", []),
        }
        for item in mapped
    ]

    with measure("PostgreSQL Playbook retrieval"):
        try:
            playbook_results = retrieve_playbooks(
                _get_playbook_engine(),
                query,
                mitre_ids=combined_mitre_ids,
                top_k=playbook_k,
            )
        except Exception as exc:
            logger.warning("Playbook retrieval skipped: %s", exc)
            playbook_results = []

    combined_results = (
        technique_results + analytic_results + d3fend_results + playbook_results
    )

    retrieval = {
        "mode": "hybrid",
        "selection_policy": {
            "attack_technique_method": "Hybrid vector + lexical + exact-ID retrieval",
            "attack_analytic_method": "Hybrid vector + lexical + exact-ID retrieval",
            "d3fend_method": "Neo4j MAPPED_TO using retrieved ATT&CK technique IDs only",
            "playbook_method": "pgvector cosine similarity (nomic-embed-text) + MITRE ID boost",
            "triage_method": "Deterministic OpenCTI/Allowlist gate + category triage playbook",
            "framework_limits": {
                "attack_techniques": top_k,
                "attack_analytics": 2,
                "d3fend": "all mapped candidates",
                "playbook": playbook_k,
                "triage_playbook": 1,
            },
            "retrieved_count": len(combined_results),
        },
        "results": combined_results,
    }

    return {
        "alert": alert,
        "retrieval_query": query,
        "retrieval": retrieval,
    }


def analyze_alert(
    alert: dict,
    top_k: int = 3,
    base_url: str = DEFAULT_BASE_URL,
    model: str = LLM_MODEL,
    use_cache: bool = True,
) -> dict:
    """Analyze an alert with deterministic triage, 1-hour behavioral cache, and hybrid RAG."""

    if not isinstance(alert, dict):
        raise TypeError("alert must be a dictionary")

    decision = evaluate_alert_triage(alert)
    triage_key = f"{decision.verdict}:{decision.policy_name or 'ai_triage'}"
    risk_part = (
        f" | Risk={decision.risk_level} ({decision.risk_score})"
        if decision.risk_score is not None or decision.risk_level
        else ""
    )
    print(f"[TRIAGE] Verdict={decision.verdict}{risk_part}")

    fingerprint = (
        behavioral_fingerprint(alert, model, triage_key=triage_key)
        if use_cache
        else None
    )

    if fingerprint is not None:
        cached_template = get_cached_report(fingerprint)
        if cached_template is not None:
            print(f"[CACHE] Hit ({fingerprint[:10]}) - hydrating report without LLM call.")
            report = _format_report_timestamps(hydrate_report(cached_template, alert))
            synced_triage = _sync_triage_with_report(decision, report)
            return {
                "report": report,
                "triage": synced_triage,
                "evidence": {
                    "alert": alert,
                    "retrieval": {"mode": "cache", "results": []},
                },
                "metadata": {
                    "model": model,
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "cache": "hit",
                    "fingerprint": fingerprint,
                    "triage": synced_triage,
                },
            }

    print(
        f"[CACHE] {'Miss (' + fingerprint[:10] + ')' if fingerprint else 'Bypassed'} - running RAG + LLM."
    )

    evidence = retrieve_evidence(
        alert,
        top_k=top_k,
        triage_decision=decision,
    )

    candidates = evidence["retrieval"]["results"]

    with measure("LLM relevance assessment + report generation"):
        report, response = generate_report(
            base_url=base_url,
            model=model,
            alert=evidence["alert"],
            candidates=candidates,
            return_behavior=False,
            unload_after=False,
        )
        report = _format_report_timestamps(report)

    if fingerprint is not None:
        templated = templatize_report(report, alert)
        save_cached_report(fingerprint=fingerprint, model=model, report_template=templated)
        print(f"[CACHE] Saved report template ({fingerprint[:10]}) for 1 hour.")

    evidence["retrieval"]["relevance_method"] = (
        "Single LLM call: triage verdict, relevance assessment, and report generation"
    )

    synced_triage = _sync_triage_with_report(decision, report)
    metadata = {
        "model": model,
        "base_url": base_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ollama_done_reason": response.get("done_reason"),
        "llm": response,
        "retrieval_mode": evidence["retrieval"].get("mode"),
        "retrieved_count": len(candidates),
        "cache": "miss" if fingerprint else "bypassed",
        "fingerprint": fingerprint,
        "triage": synced_triage,
    }
    return {
        "report": report,
        "triage": synced_triage,
        "evidence": evidence,
        "metadata": metadata,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Run hybrid Vector + Lexical RAG with deterministic triage and 1-hour behavioral cache."
    )

    parser.add_argument(
        "--model",
        choices=AVAILABLE_MODELS,
        default=LLM_MODEL,
        help="Ollama model for relevance assessment and report generation.",
    )

    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help="Ollama API base URL.",
    )

    parser.add_argument(
        "--alert",
        type=Path,
        default=ROOT / "data" / "alerts" / "auth_fail_success.json",
        help="Path to the input alert JSON file.",
    )

    parser.add_argument(
        "-k",
        type=int,
        default=3,
        help="Maximum number of ATT&CK retrieval results.",
    )

    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Bypass the 1-hour cache.",
    )

    args = parser.parse_args()

    alert_path = args.alert

    if not alert_path.is_absolute():
        alert_path = ROOT / alert_path

    if not alert_path.is_file():
        parser.error(f"Alert file not found: {alert_path}")

    if args.k < 1:
        parser.error("-k must be at least 1")

    print(f"Processing alert: {alert_path}")

    alert = json.loads(alert_path.read_text(encoding="utf-8"))

    with measure("Total pipeline execution"):
        result = analyze_alert(
            alert=alert,
            top_k=args.k,
            base_url=args.base_url,
            model=args.model,
            use_cache=not args.no_cache,
        )

    report = result["report"]
    evidence = result["evidence"]
    metadata = result["metadata"]

    output_dir = ROOT / "data" / "reports"
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = f"hybrid_rag_{timestamp}"

    report_path = output_dir / f"{stem}.md"
    evidence_path = output_dir / f"{stem}_evidence.json"
    metadata_path = output_dir / f"{stem}_metadata.json"

    report_path.write_text(report.rstrip() + "\n", encoding="utf-8")
    evidence_path.write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    metadata_path.write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print("\n" + "=" * 72)
    print(report)
    print("=" * 72)

    t_meta = metadata.get("triage", {})
    risk_info = (
        f" | Risk: {t_meta.get('risk_level')} ({t_meta.get('risk_score')})"
        if t_meta.get("risk_score") is not None or t_meta.get("risk_level")
        else ""
    )
    print(f"Triage:   {t_meta.get('verdict')}{risk_info}")
    print(f"Cache:    {metadata.get('cache')}")
    print(f"Report:   {report_path.relative_to(ROOT)}")
    print(f"Evidence: {evidence_path.relative_to(ROOT)}")
    print(f"Metadata: {metadata_path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
