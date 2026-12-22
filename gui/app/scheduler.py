"""Queues the read-only checks and the patch schedules. Run with: python -m app.scheduler"""

import logging
import signal
import threading

from sqlalchemy.exc import OperationalError

from app import schedules
from app.config import get_settings
from app.db import transaction
from app.jobs import clean_up, enqueue, enqueue_if_due
from app.models import JobKind

log = logging.getLogger("scheduler")
TICK_SECONDS = 15


def start() -> None:
    """Check everything once at startup, so that a changed DATA_MODE shows at once."""
    with transaction() as session:
        enqueue(session, JobKind.COLLECT)
        schedules.refresh(session, get_settings().timezone)


def tick() -> None:
    settings = get_settings()
    with transaction() as session:
        # Queue the full check first, so that a fresh install fills up quickly.
        enqueue_if_due(session, JobKind.COLLECT, settings.collect_interval)
        enqueue_if_due(session, JobKind.PING, settings.ping_interval)
        schedules.run_due(session, settings.timezone)
        clean_up(session, settings.history_days)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    log.info("Scheduler started")
    started = False
    while not stop.is_set():
        try:
            if not started:
                start()
                started = True
            tick()
        except OperationalError as exc:
            log.warning("Database not reachable, retrying: %s", exc.orig)
        stop.wait(TICK_SECONDS)


if __name__ == "__main__":
    main()
