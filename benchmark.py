import csv
import json
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

from app.config import DEFAULT_BASE_URL, ROOT
from app.rag_pipeline import analyze_alert


MODELS = [
    "qwen3:14b",
    "qwen2.5:7b",
    "qwen2.5:14b",
    "gpt-oss:20b",
    "qwen3.5:9b",
]

SAMPLE_DIR = ROOT / "bench-samples"
TOP_K = 3

METRICS = [
    "llm_processing_seconds",
    "pipeline_wall_seconds",
    "prompt_tokens",
    "generated_tokens",
    "prompt_tokens_per_second",
    "generated_tokens_per_second",
]


def summarize(values):
    values = [v for v in values if v is not None]

    if not values:
        return {}

    result = {
        "count": len(values),
        "average": round(statistics.mean(values), 3),
        "median": round(statistics.median(values), 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }

    if len(values) > 1:
        result["std_dev"] = round(statistics.stdev(values), 3)

    return result


def run_one(model, alert_path):
    alert = json.loads(alert_path.read_text(encoding="utf-8"))

    started = time.perf_counter()

    result = analyze_alert(
        alert=alert,
        top_k=TOP_K,
        base_url=DEFAULT_BASE_URL,
        model=model,
    )

    pipeline_wall = time.perf_counter() - started

    llm = result["metadata"]["llm"]

    prompt_tokens = llm.get("prompt_eval_count") or 0
    generated_tokens = llm.get("eval_count") or 0

    prompt_time = llm.get("prompt_eval_duration_seconds") or 0
    generation_time = llm.get("eval_duration_seconds") or 0

    llm_processing = prompt_time + generation_time

    prompt_speed = (
        prompt_tokens / prompt_time if prompt_time > 0 else 0
    )
    generation_speed = (
        generated_tokens / generation_time
        if generation_time > 0 else 0
    )

    return {
        "model": model,
        "alert": alert_path.name,
        "status": "success",
        "pipeline_wall_seconds": round(pipeline_wall, 3),
        "llm_processing_seconds": round(llm_processing, 3),
        "prompt_tokens": prompt_tokens,
        "generated_tokens": generated_tokens,
        "prompt_tokens_per_second": round(prompt_speed, 2),
        "generated_tokens_per_second": round(generation_speed, 2),
        "done_reason": llm.get("done_reason"),
        "error": "",
    }, result["report"]


def main():
    alert_files = sorted(SAMPLE_DIR.glob("*.json"))

    if len(alert_files) != 10:
        raise RuntimeError(
            f"Expected 10 JSON alerts in {SAMPLE_DIR}, "
            f"found {len(alert_files)}."
        )

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_dir = ROOT / "benchmark-results" / run_id
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_path = output_dir / "benchmark_results.csv"
    summary_path = output_dir / "benchmark_summary.json"

    columns = [
        "model",
        "alert",
        "status",
        "pipeline_wall_seconds",
        "llm_processing_seconds",
        "prompt_tokens",
        "generated_tokens",
        "prompt_tokens_per_second",
        "generated_tokens_per_second",
        "done_reason",
        "error",
    ]

    all_rows = []

    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()
        csv_file.flush()

        for model in MODELS:
            print("\n" + "=" * 65)
            print(f"MODEL: {model}")
            print("=" * 65)

            # One warm-up run per model; not included in benchmark results.
            print(f"\nWarm-up: {alert_files[0].name}")

            try:
                run_one(model, alert_files[0])
            except Exception as exc:
                print(f"Warm-up failed for {model}: {exc}")
                continue

            model_dir = output_dir / model.replace(":", "_")
            model_dir.mkdir(parents=True, exist_ok=True)

            for index, alert_path in enumerate(alert_files, start=1):
                print(
                    f"\n[{index}/{len(alert_files)}] "
                    f"{model} | {alert_path.name}"
                )

                try:
                    row, report = run_one(model, alert_path)

                    report_path = model_dir / (
                        alert_path.stem + ".md"
                    )
                    report_path.write_text(
                        report.rstrip() + "\n",
                        encoding="utf-8",
                    )

                    print(
                        f"LLM: {row['llm_processing_seconds']}s | "
                        f"Pipeline: {row['pipeline_wall_seconds']}s | "
                        f"Tokens: {row['prompt_tokens']} in / "
                        f"{row['generated_tokens']} out"
                    )

                except Exception as exc:
                    row = {
                        "model": model,
                        "alert": alert_path.name,
                        "status": "failed",
                        "pipeline_wall_seconds": None,
                        "llm_processing_seconds": None,
                        "prompt_tokens": None,
                        "generated_tokens": None,
                        "prompt_tokens_per_second": None,
                        "generated_tokens_per_second": None,
                        "done_reason": None,
                        "error": str(exc),
                    }
                    print(f"FAILED: {exc}")

                writer.writerow(row)
                csv_file.flush()
                all_rows.append(row)

    summary = {
        "run_id": run_id,
        "models": MODELS,
        "alerts": [path.name for path in alert_files],
        "warmup_runs_per_model": 1,
        "warmup_included_in_results": False,
        "top_k": TOP_K,
        "base_url": DEFAULT_BASE_URL,
        "successful_runs": sum(
            row["status"] == "success" for row in all_rows
        ),
        "failed_runs": sum(
            row["status"] == "failed" for row in all_rows
        ),
        "results": {},
    }

    for model in MODELS:
        model_rows = [
            row for row in all_rows
            if row["model"] == model and row["status"] == "success"
        ]

        summary["results"][model] = {
            metric: summarize([
                row[metric] for row in model_rows
            ])
            for metric in METRICS
        }

    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("\n" + "=" * 65)
    print("BENCHMARK FINISHED")
    print("=" * 65)
    print(f"Successful runs: {summary['successful_runs']}")
    print(f"Failed runs: {summary['failed_runs']}")
    print(f"CSV: {csv_path}")
    print(f"Summary: {summary_path}")
    print(f"Reports: {output_dir}")


if __name__ == "__main__":
    main()
