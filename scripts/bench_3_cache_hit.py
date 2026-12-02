import json
import subprocess
import time
from pathlib import Path

import app.prompts.loader as prompt_loader
from app.prompts.loader import PROMPT_DIR
from app.rag_pipeline import analyze_alert

ROOT = Path(__file__).resolve().parent.parent
CACHE_BENCH_DIR = ROOT / "bench-cache-alerts"
REPORT_DIR = ROOT / "data" / "reports" / "bench_3_cache"
OUT_JSON = ROOT / "data" / "reports" / "bench_3_cache_4cases.json"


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


def main():
    samples = sorted(CACHE_BENCH_DIR.glob("*.json"))
    if not samples:
        raise SystemExit(f"No JSON samples found in {CACHE_BENCH_DIR}")

    prompt_loader.PROMPT_FILE = PROMPT_DIR / "promptsid.md"
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    truncate_cache()

    first_alert = json.loads(samples[0].read_text(encoding="utf-8"))
    print("=========================================================================")
    print("[WARMUP] Pre-loading gpt-oss:20b into GPU VRAM (excluded from benchmark)")
    print("=========================================================================")
    analyze_alert(first_alert, use_cache=False)

    results = []
    print("\n=========================================================================")
    print(f"BENCHMARK 3: 4-CASE BEHAVIORAL CACHE EVALUATION ({CACHE_BENCH_DIR.name}/)")
    print("=========================================================================")

    for idx, path in enumerate(samples, start=1):
        print(f"\n--- [{idx}/{len(samples)}] Running: {path.name} ---")
        alert_obj = json.loads(path.read_text(encoding="utf-8"))

        t0 = time.perf_counter()
        res = analyze_alert(alert_obj, use_cache=True)
        wall_s = round(time.perf_counter() - t0, 4)

        meta = res.get("metadata", {})
        llm = meta.get("llm") or {}
        triage = res.get("triage") or {}
        cache_status = meta.get("cache", "unknown")
        llm_s = round(float(llm.get("total_duration_seconds") or 0.0), 4)

        report_file = REPORT_DIR / f"{path.stem}_report.md"
        report_file.write_text(res.get("report", "").strip() + "\n", encoding="utf-8")

        print(
            f">>> RESULT [{path.name}]: cache={cache_status.upper()} | "
            f"total_time={wall_s:.4f}s | llm_time={llm_s:.4f}s | verdict={triage.get('verdict', '-')}"
        )

        results.append(
            {
                "sample": path.name,
                "report_file": str(report_file.relative_to(ROOT)),
                "cache": cache_status,
                "fingerprint": (meta.get("fingerprint") or "-")[:12],
                "wall_s": wall_s,
                "llm_s": llm_s,
                "verdict": triage.get("verdict", "-"),
            }
        )

    baseline_s = results[0]["wall_s"]
    OUT_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print("\n=========================================================================")
    print("FINAL SUMMARY TABLE")
    print("=========================================================================")
    print("| # | Alert File | Cache | Fingerprint | LLM Time | Total Time | Time Saved | Verdict |")
    print("| :-: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
    for idx, r in enumerate(results, start=1):
        saved = baseline_s - r["wall_s"]
        pct = (saved / baseline_s * 100) if baseline_s > 0 else 0.0
        saved_str = "0.0000s (Baseline)" if idx == 1 else f"**{saved:+.4f}s** ({pct:.1f}%)"
        print(
            f"| {idx} | `{r['sample']}` | `{r['cache']}` | `{r['fingerprint']}` | "
            f"{r['llm_s']:.4f}s | **{r['wall_s']:.4f}s** | {saved_str} | `{r['verdict']}` |"
        )


if __name__ == "__main__":
    main()
