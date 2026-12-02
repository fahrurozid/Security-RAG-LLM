import asyncio
import logging
import os
import re
from datetime import datetime

import httpx

logger = logging.getLogger("cyber-rag-receiver")

ALERT_URL = os.getenv(
    "ALERT_STREAM_URL",
    "http://103.252.50.212:17771/",
)

POLL_INTERVAL = int(os.getenv("ALERT_POLL_INTERVAL", "5"))
# REQUEST_TIMEOUT = 30
REQUEST_TIMEOUT = float(os.getenv("ALERT_REQUEST_TIMEOUT", "120"))


def get_alert_id(alert: dict) -> str | None:
    """Extract log_uuid from the enriched alert description."""

    description = str(alert.get("alert_description", ""))
    match = re.search(r"log_uuid:\s*([a-fA-F0-9-]+)", description)

    if match:
        return match.group(1)

    return None


def get_timestamp(alert: dict) -> datetime:
    """Parse the alert timestamp."""

    value = alert.get("@timestamp")

    if not value:
        raise ValueError("Alert is missing @timestamp")

    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def sort_alerts(alerts: list) -> list:
    """Sort valid alerts from oldest to newest."""

    valid_alerts = []

    for alert in alerts:
        if not isinstance(alert, dict):
            continue

        try:
            timestamp = get_timestamp(alert)
            valid_alerts.append((timestamp, alert))
        except (ValueError, TypeError):
            logger.warning("Skipping alert with invalid timestamp")

    valid_alerts.sort(key=lambda item: item[0])

    return [alert for _, alert in valid_alerts]


async def receive_alerts(queue: asyncio.Queue):
    """Poll Redis and enqueue new alerts in FIFO order."""

    queued_ids = set()
    # timeout = httpx.Timeout(REQUEST_TIMEOUT)
    timeout = httpx.Timeout(
        connect=10.0,
        read=REQUEST_TIMEOUT,
        write=30.0,
        pool=10.0,
    )

    async with httpx.AsyncClient(timeout=timeout) as client:
        while True:
            try:
                response = await client.get(ALERT_URL)
                response.raise_for_status()

                alerts = response.json()

                if not isinstance(alerts, list):
                    raise ValueError("Redis endpoint must return a JSON array")

                sorted_alerts = sort_alerts(alerts)
                added = 0

                for alert in sorted_alerts:
                    alert_id = get_alert_id(alert)

                    if not alert_id:
                        logger.warning("Skipping alert without log_uuid")
                        continue

                    if alert_id in queued_ids:
                        continue

                    await queue.put(alert)
                    queued_ids.add(alert_id)
                    added += 1

                    logger.info(
                        "Alert queued: %s | Queue size: %d",
                        alert_id,
                        queue.qsize(),
                    )

                if added == 0:
                    logger.debug("No new alerts")

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.exception("Alert polling failed")

            await asyncio.sleep(POLL_INTERVAL)
