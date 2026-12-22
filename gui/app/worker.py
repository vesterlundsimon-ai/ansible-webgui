"""Runs queued jobs, one at a time. Run with: python -m app.worker

This is the only process that holds the SSH key and the vault password.
"""

import logging
import signal
import threading

from sqlalchemy.exc import OperationalError

from app.config import Settings, get_settings
from app.db import transaction
from app.jobs import claim_next, enqueue_for_new_nodes, finish, mark_interrupted
from app.mock import mock_results
from app.models import JobKind
from app.results import store_results, sync_inventory
from app.runner import RunFailed, read_inventory, run_check

log = logging.getLogger("worker")
POLL_SECONDS = 2
stop = threading.Event()


def run_job(settings: Settings, job_id: int, kind: JobKind) -> None:
    inventory = read_inventory(settings)
    with transaction() as session:
        sync_inventory(session, inventory)
    hosts = list(inventory)
    if not hosts:
        return
    if settings.mock_data:
        results = mock_results(kind, hosts)
    else:
        results = run_check(settings, kind, hosts, cancelled=stop.is_set)
    with transaction() as session:
        store_results(session, job_id, kind, results)
        if kind == JobKind.PING:
            enqueue_for_new_nodes(session)


def work_once(settings: Settings) -> bool:
    """Run the next job. Returns False when the queue is empty."""
    with transaction() as session:
        job = claim_next(session)
        if job is None:
            return False
        job_id, kind = job.id, JobKind(job.kind)

    log.info("Job %s (%s) started", job_id, kind)
    error = None
    try:
        run_job(settings, job_id, kind)
    except RunFailed as exc:
        error = str(exc)
    except OperationalError:
        raise
    except Exception as exc:
        # Log only the type: the message could contain data from a playbook.
        log.error("Job %s crashed with %s", job_id, type(exc).__name__)
        error = f"Internal error ({type(exc).__name__})."
    with transaction() as session:
        finish(session, job_id, error)
    log.info("Job %s %s", job_id, "failed" if error else "finished")
    return True


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    settings = get_settings()
    log.info("Worker started with %s data", "mock" if settings.mock_data else "live")
    recovered = False
    while not stop.is_set():
        try:
            if not recovered:
                with transaction() as session:
                    mark_interrupted(session)
                recovered = True
            if work_once(settings):
                continue
        except OperationalError as exc:
            log.warning("Database not reachable, retrying: %s", exc.orig)
            recovered = False
        stop.wait(POLL_SECONDS)


if __name__ == "__main__":
    main()
