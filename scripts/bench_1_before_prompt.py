import json
import subprocess
import time
from pathlib import Path

import app.prompts.loader as prompt_loader
from app.prompts.loader import PROMPT_DIR
from app.rag_pipeline import analyze_alert

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "bench-alerts"
REPORT_DIR = ROOT / "data" / "reports" / "bench_1_before"
OUT_JSON = ROOT / "data" / "reports" / "bench_1_before.json"


def load_alert(path: Path) -> dict:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, list) and raw and isinstance(raw[0], dict):
        return raw[0]
    if isinstance(raw, dict):
        return raw
    raise ValueError(f"Unsupported JSON structure in {path.name}")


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
    samples = sorted(BENCH_DIR.glob("*.json"))
    if not samples:
        raise SystemExit(f"No JSON samples found in {BENCH_DIR}")

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    truncate_cache()
    prompt_loader.PROMPT_FILE = PROMPT_DIR / "before_prompt.md"

    print("[WARMUP] Loading gpt-oss:20b into VRAM...")
    analyze_alert(load_alert(samples[0]), use_cache=False)

    print(f"\n=== BENCHMARK 1: BEFORE PROMPT (before_prompt.md) | {len(samples)} alerts ===")
    results = []
    for path in samples:
        alert = load_alert(path)
        t0 = time.perf_counter()
        res = analyze_alert(alert, use_cache=False)
        wall_s = round(time.perf_counter() - t0, 3)
        llm = res.get("metadata", {}).get("llm", {})

        report_file = REPORT_DIR / f"{path.stem}_report.md"
        report_file.write_text(res.get("report", "").strip() + "\n", encoding="utf-8")

        results.append(
            {
                "sample": path.name,
                "report_file": str(report_file.relative_to(ROOT)),
                "wall_s": wall_s,
                "ollama_s": round(float(llm.get("total_duration_seconds") or wall_s), 3),
                "prompt_tokens": llm.get("prompt_eval_count") or 0,
                "eval_tokens": llm.get("eval_count") or 0,
            }
        )

    # Wipe all cached reports from PostgreSQL after old-prompt benchmark
    truncate_cache()
    print("\n[CLEANUP] Truncated analysis_cache in PostgreSQL (0 old-prompt reports retained).")

    OUT_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    avg_s = sum(r["wall_s"] for r in results) / len(results)
    print("\n| Alert Sample | Saved Report MD | Wall Time | Prompt Tokens | Output Tokens |")
    print("| :--- | :--- | :---: | :---: | :---: |")
    for r in results:
        print(
            f"| `{r['sample']}` | `{r['report_file']}` | {r['wall_s']:.2f}s | "
            f"{r['prompt_tokens']} | {r['eval_tokens']} |"
        )
    print(f"\nAverage Execution Time (Before Prompt): {avg_s:.2f}s/alert")


if __name__ == "__main__":
    main()
