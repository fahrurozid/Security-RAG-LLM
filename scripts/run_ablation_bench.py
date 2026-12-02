import copy
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import app.prompts.loader as prompt_loader
from app.prompts.loader import PROMPT_DIR
from app.rag_pipeline import analyze_alert

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "bench-samples"
REPORT_OUT = ROOT / "data" / "reports" / "ablation_benchmark_report.md"


def truncate_cache():
    subprocess.run(
        [
            "sudo", "docker", "exec", "-i", "cyber-rag-postgres",
            "psql", "-U", "raguser", "-d", "cyber_rag",
            "-c", "TRUNCATE TABLE analysis_cache;",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def build_behavioral_variant(alert: dict) -> dict:
    """Create a realistic repeat alert with a new UUID, timestamp, and IP for behavioral cache hit testing."""
    clone = copy.deepcopy(alert)
    clone["alert_id"] = 888888
    clone["log_uuid"] = "99999999-8888-7777-6666-555555555555"
    if isinstance(clone.get("alert_description"), str):
        clone["alert_description"] = clone["alert_description"].replace(
            "192.168.51.", "10.10.99."
        )
    orig = clone.get("original")
    if isinstance(orig, dict):
        orig["id"] = "1795000000.999999"
        orig["timestamp"] = datetime.now(timezone.utc).isoformat()
    return clone


def run_batch(samples: list[Path], prompt_filename: str, use_cache: bool) -> list[dict]:
    prompt_loader.PROMPT_FILE = PROMPT_DIR / prompt_filename
    rows = []
    for path in samples:
        alert = json.loads(path.read_text(encoding="utf-8"))
        t0 = time.perf_counter()
        res = analyze_alert(alert, use_cache=use_cache)
        wall_s = time.perf_counter() - t0
        meta = res.get("metadata", {})
        llm = meta.get("llm", {})
        triage = res.get("triage", {})
        rows.append(
            {
                "sample": path.name,
                "wall_s": round(wall_s, 3),
                "ollama_s": round(float(llm.get("total_duration_seconds") or wall_s), 3),
                "prompt_tokens": llm.get("prompt_eval_count") or 0,
                "eval_tokens": llm.get("eval_count") or 0,
                "cache": meta.get("cache"),
                "verdict": triage.get("verdict", "-"),
                "category": triage.get("category", "-"),
            }
        )
    return rows


def main():
    samples = sorted(BENCH_DIR.glob("*.json"))
    if not samples:
        raise SystemExit(f"No JSON samples found in {BENCH_DIR}")

    print(f"Found {len(samples)} benchmark alerts: {[s.name for s in samples]}")

    # Warm up Ollama VRAM once so model load latency doesn't bias Phase 1
    print("\n[0/3] Warming up gpt-oss:20b in Ollama VRAM...")
    prompt_loader.PROMPT_FILE = PROMPT_DIR / "promptsid.md"
    warmup_alert = json.loads(samples[0].read_text(encoding="utf-8"))
    analyze_alert(warmup_alert, use_cache=False)

    # PHASE 1: Old prompt (before_prompt.md), no cache, then wipe DB
    print("\n[1/3] Running Phase 1: BEFORE PROMPT (before_prompt.md)...")
    truncate_cache()
    phase1 = run_batch(samples, "before_prompt.md", use_cache=False)
    truncate_cache()
    print("[1/3] Wiped analysis_cache in PostgreSQL after Phase 1.")

    # PHASE 2: New prompt (promptsid.md), cache misses (stores templates for Phase 3)
    print("\n[2/3] Running Phase 2: AFTER PROMPT (promptsid.md - Cache Misses)...")
    phase2 = run_batch(samples, "promptsid.md", use_cache=True)

    # PHASE 3: Behavioral cache hit test using powershell_baypass.json (or first sample)
    target_sample = next((s for s in samples if "powershell" in s.name), samples[0])
    print(f"\n[3/3] Running Phase 3: BEHAVIORAL CACHE HIT TEST ({target_sample.name})...")
    prompt_loader.PROMPT_FILE = PROMPT_DIR / "promptsid.md"
    variant_alert = build_behavioral_variant(json.loads(target_sample.read_text(encoding="utf-8")))
    t0 = time.perf_counter()
    hit_res = analyze_alert(variant_alert, use_cache=True)
    hit_wall_s = round(time.perf_counter() - t0, 4)

    p2_target = next(r for r in phase2 if r["sample"] == target_sample.name)
    p1_target = next(r for r in phase1 if r["sample"] == target_sample.name)

    avg_p1 = sum(r["wall_s"] for r in phase1) / len(phase1)
    avg_p2 = sum(r["wall_s"] for r in phase2) / len(phase2)
    prompt_saved_s = avg_p1 - avg_p2
    prompt_saved_pct = (prompt_saved_s / avg_p1 * 100) if avg_p1 else 0.0

    cache_saved_vs_p2 = p2_target["wall_s"] - hit_wall_s
    cache_saved_vs_p1 = p1_target["wall_s"] - hit_wall_s

    lines = [
        "# Cyber-RAG Ablation Benchmark Report (Prompt Optimization vs. Behavioral Cache)",
        "",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Model:** `gpt-oss:20b`",
        f"- **Alerts Tested ({len(samples)}):** {', '.join(s.name for s in samples)}",
        "",
        "## 1. Per-Alert Latency Comparison: Before Prompt vs. After Prompt (No Cache Hit)",
        "",
        "| Alert Sample | Before (`before_prompt.md`) | After (`promptsid.md`) | Time Saved | Reduction | Tokens (Before -> After) | Triage Verdict |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r1, r2 in zip(phase1, phase2):
        diff = r1["wall_s"] - r2["wall_s"]
        pct = (diff / r1["wall_s"] * 100) if r1["wall_s"] else 0.0
        tok_str = f"{r1['prompt_tokens']}+{r1['eval_tokens']} -> {r2['prompt_tokens']}+{r2['eval_tokens']}"
        lines.append(
            f"| `{r1['sample']}` | {r1['wall_s']:.2f}s | {r2['wall_s']:.2f}s | "
            f"**{diff:+.2f}s** | **{pct:.1f}%** | {tok_str} | `{r2['verdict']}` |"
        )

    lines.extend(
        [
            "",
            "## 2. Behavioral Cache Hit Benchmark (`promptsid.md`)",
            "",
            f"- **Target Behavior Tested:** `{target_sample.name}` (mutated `alert_id`, `log_uuid`, timestamp, and IP subnet)",
            f"- **Phase 1 (`before_prompt.md`, uncached):** `{p1_target['wall_s']:.2f}s`",
            f"- **Phase 2 (`promptsid.md`, cache miss):** `{p2_target['wall_s']:.2f}s`",
            f"- **Phase 3 (`promptsid.md`, behavioral cache hit):** `{hit_wall_s:.4f}s` (`cache={hit_res['metadata'].get('cache')}`)",
            f"- **Time Saved by Behavioral Cache vs. New Prompt Miss:** **{cache_saved_vs_p2:.2f}s** ({(cache_saved_vs_p2 / p2_target['wall_s'] * 100):.1f}% faster)",
            f"- **Total End-to-End Time Saved vs. Old Prompt Baseline:** **{cache_saved_vs_p1:.2f}s** ({(cache_saved_vs_p1 / p1_target['wall_s'] * 100):.1f}% faster)",
            "",
            "## 3. Executive Summary",
            "",
            f"- **Average Latency (`before_prompt.md`):** `{avg_p1:.2f}s` / alert",
            f"- **Average Latency (`promptsid.md`, cache miss):** `{avg_p2:.2f}s` / alert (**{prompt_saved_s:+.2f}s** / **{prompt_saved_pct:.1f}%** saved purely from prompt & context optimization)",
            f"- **Behavioral Cache Hit Latency:** `{hit_wall_s:.4f}s` / alert",
        ]
    )

    REPORT_OUT.parent.mkdir(parents=True, exist_ok=True)
    REPORT_OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n" + "=" * 80)
    print("\n".join(lines))
    print("=" * 80)
    print(f"Saved report to: {REPORT_OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
