import asyncio
import logging

from app.timing import measure
from app.workers.alert_receiver import receive_alerts
from app.workers.alert_worker import process_alert
from app.workers.result_sender import (
    publish_result,
    start_result_server,
)

logger = logging.getLogger("cyber-rag-pipeline")

RESULT_RETRY_INTERVAL = 5


_delivery_tasks: set[asyncio.Task] = set()


async def _deliver_with_retry(result: dict, log_uuid: str) -> None:
    """Retry publishing a completed alert result without blocking the queue worker."""

    while True:
        try:
            published = await publish_result(result)

            if published:
                logger.info(
                    "Result published for alert: %s",
                    log_uuid,
                )
                return

            logger.warning(
                "Result delivery pending for alert %s; retrying in %ds",
                log_uuid,
                RESULT_RETRY_INTERVAL,
            )

        except asyncio.CancelledError:
            raise

        except Exception:
            logger.exception(
                "Result delivery failed for alert %s",
                log_uuid,
            )

        await asyncio.sleep(RESULT_RETRY_INTERVAL)


async def handle_alert(alert: dict):
    """Process an alert and schedule background result delivery."""

    with measure("Total pipeline execution"):
        result = await asyncio.to_thread(process_alert, alert)

        log_uuid = result.get("log_uuid", "unknown")

        logger.info(
            "RAG processing finished for log_uuid: %s | Status: %s",
            log_uuid,
            result.get("status"),
        )

        task = asyncio.create_task(_deliver_with_retry(result, log_uuid))
        _delivery_tasks.add(task)
        task.add_done_callback(_delivery_tasks.discard)


async def alert_worker(queue: asyncio.Queue):
    """Process queued alerts sequentially."""

    logger.info("FIFO alert worker started")

    while True:
        alert = await queue.get()

        try:
            log_uuid = alert.get("log_uuid", "unknown")

            logger.info(
                "Dequeued alert: %s | Remaining queue: %d",
                log_uuid,
                queue.qsize(),
            )

            await handle_alert(alert)

        except asyncio.CancelledError:
            raise

        except Exception:
            logger.exception("Unexpected alert worker error")

        finally:
            queue.task_done()


async def main():
    logger.info("Starting Cyber RAG pipeline")

    queue = asyncio.Queue()

    runner = await start_result_server()

    receiver_task = asyncio.create_task(
        receive_alerts(queue),
        name="alert-receiver",
    )

    worker_task = asyncio.create_task(
        alert_worker(queue),
        name="alert-worker",
    )

    try:
        await asyncio.gather(receiver_task, worker_task)

    finally:
        receiver_task.cancel()
        worker_task.cancel()

        await asyncio.gather(
            receiver_task,
            worker_task,
            return_exceptions=True,
        )

        await runner.cleanup()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Cyber RAG pipeline stopped")
