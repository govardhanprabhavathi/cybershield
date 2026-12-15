"""Background stream detection worker entrypoint (`python -m app.worker`)."""

import asyncio
import signal
import sys

from app.core.config import get_settings
from app.core.database import Base, close_db, get_engine
from app.core.logging import logger, setup_logging
from app.core.redis import close_redis, get_redis
from services.runtime_security.worker_pool import DetectionWorkerPool


async def run_worker_loop(stop_event: asyncio.Event, concurrency: int = 4) -> None:
    """Initialize backing stores and continuously consume Redis telemetry stream batches."""
    settings = get_settings()
    setup_logging(environment=settings.ENVIRONMENT, debug=settings.DEBUG)
    logger.info(f"Starting CyberShield runtime detection worker (concurrency={concurrency})...")

    engine = await get_engine()
    async with engine.begin() as conn:
        import app.models  # noqa: F401 - register SQLAlchemy ORM metadata

        await conn.run_sync(Base.metadata.create_all)

    await get_redis()

    pool = DetectionWorkerPool(concurrency=concurrency)

    try:
        while not stop_event.is_set():
            try:
                incidents = await pool.process_cycle(count_per_worker=50, block_ms=250)
                if incidents:
                    logger.info(f"Worker pool processed {len(incidents)} incident(s) in cycle.")
            except Exception as exc:  # noqa: BLE001
                logger.error(f"Runtime worker cycle error: {exc}")

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=0.5)
            except TimeoutError:
                continue
    finally:
        logger.info("Shutting down runtime detection worker...")
        await close_db()
        await close_redis()
        logger.info("Runtime detection worker shutdown complete.")


def main() -> None:
    """CLI entrypoint for `python -m app.worker`."""
    stop_event = asyncio.Event()

    async def _runner() -> None:
        loop = asyncio.get_running_loop()
        if sys.platform != "win32":
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(sig, stop_event.set)
        await run_worker_loop(stop_event=stop_event)

    try:
        asyncio.run(_runner())
    except KeyboardInterrupt:
        stop_event.set()


if __name__ == "__main__":
    main()
