import json
import subprocess
import time
from pathlib import Path

import app.prompts.loader as prompt_loader
from app.prompts.loader import PROMPT_DIR
from app.rag_pipeline import analyze_alert

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "bench-alerts"
REPORT_DIR = ROOT / "data" / "reports" / "bench_2_after"
BEFORE_JSON = ROOT / "data" / "reports" / "bench_1_before.json"
OUT_JSON = ROOT / "data" / "reports" / "bench_2_after.json"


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
    prompt_loader.PROMPT_FILE = PROMPT_DIR / "promptsid.md"

    print("[WARMUP] Ensuring gpt-oss:20b is warm in VRAM...")
    analyze_alert(load_alert(samples[0]), use_cache=False)

    print(f"\n=== BENCHMARK 2: AFTER PROMPT (promptsid.md, Cache Misses) | {len(samples)} alerts ===")
    results = []
    for path in samples:
        alert = load_alert(path)
        t0 = time.perf_counter()
        res = analyze_alert(alert, use_cache=True)
        wall_s = round(time.perf_counter() - t0, 3)
        meta = res.get("metadata", {})
        llm = meta.get("llm", {})
        triage = res.get("triage", {})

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
                "cache": meta.get("cache"),
                "verdict": triage.get("verdict", "-"),
            }
        )

    OUT_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    before_map = {}
    if BEFORE_JSON.is_file():
        before_map = {r["sample"]: r for r in json.loads(BEFORE_JSON.read_text(encoding="utf-8"))}

    print("\n| Alert Sample | Saved Report MD | Before | After | Saved | Reduction | Verdict |")
    print("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
    for r in results:
        b = before_map.get(r["sample"])
        if b:
            saved = b["wall_s"] - r["wall_s"]
            pct = (saved / b["wall_s"] * 100) if b["wall_s"] else 0.0
            print(
                f"| `{r['sample']}` | `{r['report_file']}` | {b['wall_s']:.2f}s | {r['wall_s']:.2f}s | "
                f"**{saved:+.2f}s** | **{pct:.1f}%** | `{r['verdict']}` |"
            )
        else:
            print(f"| `{r['sample']}` | `{r['report_file']}` | - | {r['wall_s']:.2f}s | - | - | `{r['verdict']}` |")

    avg_after = sum(r["wall_s"] for r in results) / len(results)
    if before_map:
        matched = [before_map[r["sample"]]["wall_s"] for r in results if r["sample"] in before_map]
        if matched:
            avg_before = sum(matched) / len(matched)
            diff = avg_before - avg_after
            print(f"\nAverage Execution Time: {avg_before:.2f}s -> {avg_after:.2f}s ({diff:+.2f}s / {diff / avg_before * 100:.1f}% reduction)")
    else:
        print(f"\nAverage Execution Time (After Prompt): {avg_after:.2f}s/alert")


if __name__ == "__main__":
    main()
