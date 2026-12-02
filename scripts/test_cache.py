import json
import logging
import time
from pathlib import Path

from app.workers.alert_worker import process_alert

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

SAMPLE = Path("bench-samples/auth-cache.json")


def main():
    with SAMPLE.open("r", encoding="utf-8") as file:
        alerts = json.load(file)

    if isinstance(alerts, dict):
        alerts = [alerts]

    if not isinstance(alerts, list) or not alerts:
        raise ValueError("Test file must contain a JSON object or a non-empty array.")

    print(f"\nTesting behavior cache with {len(alerts)} alerts")
    print(f"Sample: {SAMPLE}")
    print("=" * 70)

    results = []

    for number, alert in enumerate(alerts, start=1):
        alert_id = alert.get("alert_id", "unknown")
        log_uuid = alert.get("log_uuid", "unknown")

        print(f"\n{'=' * 70}")
        print(f"Alert {number}/{len(alerts)}")
        print(f"Alert ID: {alert_id}")
        print(f"Log UUID: {log_uuid}")
        print("-" * 70)

        start = time.perf_counter()

        try:
            result = process_alert(alert, use_exact_cache=False)
            elapsed = time.perf_counter() - start

            report = result.get("incident_report")
            status = result.get("status")

            print(f"Status: {status}")
            print(f"Time: {elapsed:.2f} seconds")
            print(
                f"Report size: " f"{len(report.encode('utf-8')) if report else 0} bytes"
            )

            metadata = result.get("metadata")
            if isinstance(metadata, dict):
                print("Metadata:", json.dumps(metadata, indent=2, ensure_ascii=False))

            print("Result keys:", list(result.keys()))

            if status != "completed":
                print(f"Error: {result.get('error')}")

            results.append(
                {
                    "alert_id": alert_id,
                    "status": status,
                    "elapsed": elapsed,
                    "report": report,
                }
            )

        except Exception as error:
            elapsed = time.perf_counter() - start
            print(f"FAILED after {elapsed:.2f} seconds: {error}")

            results.append(
                {
                    "alert_id": alert_id,
                    "status": "error",
                    "elapsed": elapsed,
                    "report": None,
                }
            )

    print(f"\n{'=' * 70}")
    print("FINAL SUMMARY")
    print("=" * 70)

    for item in results:
        size = len(item["report"].encode("utf-8")) if item["report"] else 0
        print(
            f"Alert {item['alert_id']}: "
            f"{item['status']} | "
            f"{item['elapsed']:.2f}s | "
            f"{size} bytes"
        )

    successful = sum(item["status"] == "completed" for item in results)

    print("-" * 70)
    print(f"Successful: {successful}/{len(alerts)}")


if __name__ == "__main__":
    main()
