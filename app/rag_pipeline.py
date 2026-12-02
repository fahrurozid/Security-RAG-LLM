import argparse
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from app.cache import (
    behavioral_fingerprint,
    get_cached_report,
    hydrate_report,
    save_cached_report,
    templatize_report,
)
from app.config import ROOT, DEFAULT_BASE_URL, LLM_MODEL, AVAILABLE_MODELS
from app.graph_retriever import retrieve_d3fend_mappings
from app.retriever import (
    build_retrieval_query,
    get_triage_playbook,
    search_attack_knowledge,
)
from app.report_generator import generate_report
from app.timing import measure
from app.feedback import search_triage_precedents
from app.triage import TriageDecision, evaluate_alert_triage

logger = logging.getLogger("cyber-rag-pipeline")


_ISO_TS_RX = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})"
)


def _to_readable_timestamp(ts_str: str, tz_name: str = "Asia/Jakarta") -> str:
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    cleaned = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", cleaned)
    dt = datetime.fromisoformat(cleaned)
    local_dt = dt.astimezone(ZoneInfo(tz_name))
    return local_dt.strftime("%Y-%m-%d %H:%M:%S %Z")


def _format_report_timestamps(report: str, tz_name: str = "Asia/Jakarta") -> str:
    # Normalize non-breaking hyphens (\u2011) if the LLM emits them in ISO dates
    normalized = report.replace("\u2011", "-")

    def _replace_line(match: re.Match) -> str:
        prefix, val = match.group(1), match.group(2).strip()
        m_iso = _ISO_TS_RX.search(val)
        if not m_iso:
            return match.group(0)
        try:
            readable = _to_readable_timestamp(m_iso.group(0), tz_name=tz_name)
            return f"{prefix}{readable}"
        except ValueError:
            return match.group(0)

    return re.sub(
        r"(-\s*Tanggal\s*&\s*Waktu:\s*)([^\n]+)",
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
) -> dict:
    """Retrieve ATT&CK techniques, analytics, mapped D3FEND, and triage playbook."""

    with measure("Alert loading"):
        if isinstance(alert_input, Path):
            alert = json.loads(alert_input.read_text(encoding="utf-8"))
        elif isinstance(alert_input, dict):
            alert = alert_input
        else:
            raise TypeError("alert_input must be a Path or dict")

    with measure("Query construction"):
        query = build_retrieval_query(alert)

    with measure("PostgreSQL ATT&CK retrieval"):
        attack = search_attack_knowledge(
            query,
            technique_k=top_k,
            analytic_k=0,
        )

        technique_results = attack["techniques"]
        analytic_results = attack["analytics"]

    technique_ids = [
        item["external_id"] for item in technique_results if item.get("external_id")
    ]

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

    combined_results = technique_results + analytic_results + d3fend_results

    retrieval = {
        "mode": "hybrid",
        "selection_policy": {
            "attack_technique_method": "Hybrid vector + lexical + exact-ID retrieval",
            "attack_analytic_method": "Hybrid vector + lexical + exact-ID retrieval",
            "d3fend_method": "Neo4j MAPPED_TO using retrieved ATT&CK technique IDs only",
            "triage_method": "Deterministic OpenCTI/Allowlist gate + category triage playbook",
            "framework_limits": {
                "attack_techniques": top_k,
                "attack_analytics": 2,
                "d3fend": "all mapped candidates",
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
