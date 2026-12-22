"""Runs queued jobs. Run with: python -m app.worker

This is the only process that holds the SSH key and the vault password. It has
one thread for status checks, two for preparing runs and a few for running
playbooks, so that a long playbook doesn't stop the checks.
"""

import logging
import signal
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from itertools import groupby
from pathlib import Path

from sqlalchemy import func, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app import patching
from app.catalog import find_playbook, read_catalog, snapshot, sync_catalog
from app.config import Settings, get_settings
from app.db import transaction
from app.jobs import (
    claim_check,
    claim_preparation,
    claim_run,
    enqueue,
    enqueue_for_new_nodes,
    finish,
    interrupt,
    recover,
)
from app.mock import mock_results, mock_run
from app.models import HostStatus, Job, JobHost, JobKind, JobOutput, JobStatus, Node, now
from app.results import store_results, store_run, sync_inventory
from app.runner import (
    RunFailed,
    RunResult,
    clean_output,
    list_target_hosts,
    read_inventory,
    run_check,
    run_playbook,
    snapshot_settings,
)

log = logging.getLogger("worker")
POLL_SECONDS = 1
MAX_OUTPUT = 5_000_000
MAX_SOURCE = 200_000
PREVIEW_TIMEOUT = 1800
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
stop = threading.Event()


# --- Status checks -----------------------------------------------------------


def check_servers(settings: Settings, job_id: int, kind: JobKind) -> None:
    inventory = read_inventory(settings)
    catalog = read_catalog(settings.ansible_dir)
    with transaction() as session:
        sync_inventory(session, inventory)
        sync_catalog(session, catalog)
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


def check_once(settings: Settings) -> bool:
    """Do the next check. Returns False when there is nothing to do."""
    with transaction() as session:
        job = claim_check(session)
        if job is None:
            return False
        job_id, kind = job.id, JobKind(job.kind)
    log.info("Job %s (%s) started", job_id, kind)
    error = describe_error(job_id, lambda: check_servers(settings, job_id, kind))
    persist(lambda session: finish(session, job_id, error))
    log.info("Job %s %s", job_id, "failed" if error else "finished")
    return True


# --- Preparing a run: which servers exactly, and which files? ------------------


def prepare_once(settings: Settings) -> bool:
    with transaction() as session:
        job = claim_preparation(session)
        if job is None:
            return False
        job_id, playbook, selection, options = job.id, job.playbook, job.selection, job.options
        # An admin approved the exact servers when they approved the schedule.
        approved = job.schedule_id is not None

    def prepare() -> None:
        with tempfile.TemporaryDirectory(prefix="prepare-") as workdir:
            copy = Path(workdir) / "ansible"
            digest = snapshot(settings.ansible_dir, copy)
            copied = snapshot_settings(settings, copy)
            inventory = read_inventory(copied)
            hosts = resolve(copied, playbook, selection, inventory, patch=bool(options))
            source = (copy / "playbooks" / playbook).read_text()[:MAX_SOURCE]
            with transaction() as session:
                sync_inventory(session, inventory)
            if options:
                rows = preview_patch(copied, job_id, hosts, options)
                if rows is None:
                    return  # Cancelled, or the worker is stopping.
            else:
                rows = [{"host": host, "status": HostStatus.PLANNED} for host in hosts]
        source = clean_output(source, settings)
        planned = any(row["status"] == HostStatus.PLANNED for row in rows)
        values = {"digest": digest, "source": source}
        if planned and approved:
            values |= {"status": JobStatus.QUEUED, "confirmed_at": func.now()}
        elif planned:
            values |= {"status": JobStatus.READY, "ready_at": func.now()}
        elif all(row.get("idle") for row in rows):
            values |= {"status": JobStatus.SUCCEEDED, "finished_at": func.now()}
        else:
            error = "Nothing was patched. See the reason for each server."
            values |= {"status": JobStatus.FAILED, "error": error, "finished_at": func.now()}
        for row in rows:
            row.pop("idle", None)
        with transaction() as session:
            ids = {name: node_id for name, node_id in session.execute(select(Node.name, Node.id))}
            changed = session.execute(
                update(Job)
                .where(Job.id == job_id, Job.status == JobStatus.PREPARING)
                .values(values)
            )
            if changed.rowcount:  # Otherwise it was cancelled meanwhile.
                for row in rows:
                    session.add(JobHost(job_id=job_id, node_id=ids[row.pop("host")], **row))

    error = describe_error(job_id, prepare)
    if error:
        persist(
            lambda session: session.execute(
                update(Job)
                .where(Job.id == job_id, Job.status == JobStatus.PREPARING)
                .values(status=JobStatus.FAILED, error=error, finished_at=func.now())
            )
        )
    return True


def preview_patch(
    settings: Settings, job_id: int, hosts: list[str], options: dict
) -> list[dict] | None:
    """Do a dry run on every server. Returns the job's rows, or None when cancelled."""

    def cancelled() -> bool:
        with transaction() as session:
            status = session.scalar(select(Job.status).where(Job.id == job_id))
        return stop.is_set() or status != JobStatus.PREPARING

    execute = mock_run if settings.mock_data else run_playbook
    result = execute(
        replace(settings, run_timeout=PREVIEW_TIMEOUT),
        patching.PLAYBOOK,
        hosts,
        True,
        lambda _: None,
        cancelled,
        patching.variables(options, len(hosts)),
    )
    if result.status == "canceled":
        return None
    if result.status == "timeout":
        raise RunFailed("The preview took too long. Try fewer servers.")

    own_boot_id = BOOT_ID.read_text().strip()
    rows, planned = [], []
    for host in hosts:
        row = {"host": host, "status": HostStatus.EXCLUDED}
        report = result.plans.get(host)
        if report:
            row["plan"] = patching.make_plan(report, options, report["os_version"])
        if message := result.messages.get(host):
            row["message"] = message
        elif not report:
            row["message"] = "The preview returned no result."
        elif report["boot_id"] == own_boot_id:
            row["message"] = "The GUI runs on this server, so update it by hand."
        elif reason := patching.reason_to_leave_out(row["plan"], options):
            row["message"], row["idle"] = reason, True
        else:
            row["status"] = HostStatus.PLANNED
            planned.append(host)
        rows.append(row)
    turns = patching.batches(planned, options["first"], options["size"])
    turn = {host: number for number, batch in enumerate(turns) for host in batch}
    for row in rows:
        row["batch"] = turn.get(row["host"])
    return rows


def resolve(
    settings: Settings, playbook: str, selection: dict, inventory: dict[str, list[str]], patch: bool
) -> list[str]:
    """Turn the ticked groups and hosts into the exact list of servers."""
    # patch.yml is hidden from the list, because it has its own page.
    entry = None if patch else find_playbook(settings.ansible_dir, playbook)
    if entry is None and not patch:
        raise RunFailed("This playbook is no longer in the repository.")
    if entry and entry.problem:
        raise RunFailed(f"This playbook can't run from the GUI. {entry.problem}")
    groups, wanted = set(selection["groups"]), set(selection["hosts"])
    if missing := wanted - set(inventory):
        raise RunFailed(f"No longer in the inventory: {', '.join(sorted(missing))}")
    chosen = [h for h, of in inventory.items() if h in wanted or groups.intersection(of)]
    hosts = list_target_hosts(settings, playbook, chosen)
    if not hosts:
        pattern = entry.hosts if entry else "all"
        raise RunFailed(f"This playbook runs on “{pattern}”, which matches none of them.")
    return hosts


# --- Running a playbook --------------------------------------------------------


class Output:
    """Buffers output and saves it about once a second.

    A database that is briefly gone must not stop a playbook halfway, so failed
    saves are retried later.
    """

    def __init__(self, job_id: int):
        self.job_id = job_id
        self.buffer: list[str] = []
        self.size = 0
        self.saved_at = 0.0
        self.cancelled = False

    def add(self, text: str) -> None:
        if self.size > MAX_OUTPUT:
            return
        self.size += len(text)
        if self.size > MAX_OUTPUT:
            text = "The rest of the output is not shown, because it is too long."
        self.buffer.append(text + "\n")

    def poll(self) -> bool:
        """Called about once a second while the playbook runs. True means: stop."""
        if time.monotonic() - self.saved_at >= 1:
            try:
                with transaction() as session:
                    self.save(session)
                    query = select(Job.cancelled_by).where(Job.id == self.job_id)
                    self.cancelled = session.scalar(query) is not None
                self.buffer.clear()
            except OperationalError:
                log.warning("Job %s: output not saved yet, database not reachable", self.job_id)
            self.saved_at = time.monotonic()
        return self.cancelled or stop.is_set()

    def save(self, session: Session) -> None:
        if self.buffer:
            session.add(JobOutput(job_id=self.job_id, text="".join(self.buffer)))


def run_once(settings: Settings) -> bool:
    with transaction() as session:
        job = claim_run(session)
        if job is None:
            return False
        job_id, playbook, check_mode, digest = job.id, job.playbook, job.check_mode, job.digest
        options, end_at = job.options, job.end_at
        session.flush()
        rows = session.execute(
            select(Node.name, JobHost.batch)
            .join(JobHost)
            .where(
                JobHost.job_id == job_id,
                JobHost.status.in_([HostStatus.PLANNED, HostStatus.RUNNING]),
            )
            .order_by(JobHost.batch, Node.name)
        ).all()
    hosts = [name for name, _ in rows]
    # An ordinary playbook has one batch. It can have its own "serial" inside.
    turns = [[name for name, _ in group] for _, group in groupby(rows, key=lambda row: row[1])]
    log.info("Job %s started %s on %s servers", job_id, playbook, len(hosts))
    output, result, started, completed = Output(job_id), None, False, False

    def run() -> None:
        nonlocal result, started, completed
        with tempfile.TemporaryDirectory(prefix="snapshot-") as workdir:
            copy = Path(workdir) / "ansible"
            if snapshot(settings.ansible_dir, copy) != digest:
                raise RunFailed(
                    "Nothing was run. The playbooks or the inventory have changed since you "
                    "confirmed. Start again to see the current list of servers."
                )
            copied = snapshot_settings(settings, copy)
            # The files are the same, but an inventory can also be a script.
            if set(list_target_hosts(copied, playbook, hosts)) != set(hosts):
                raise RunFailed("Nothing was run. The list of servers has changed.")
            started = True
            execute = mock_run if settings.mock_data else run_playbook
            if not options:
                result = execute(copied, playbook, hosts, check_mode, output.add, output.poll)
                completed = True
                return
            for batch in turns:
                output.saved_at = 0  # Ask the database now whether someone pressed Stop.
                if output.poll() or (end_at and now() >= end_at):
                    return
                persist(lambda session, batch=batch: start_batch(session, job_id, batch))
                if stop.is_set():
                    return
                names = ", ".join(batch)
                output.add(f"\n===== Batch {turns.index(batch) + 1} of {len(turns)}: {names} =====")
                # Stopping halfway through an update is dangerous, so a person can
                # only stop a patch run between two batches.
                result = execute(
                    copied, playbook, batch, False, output.add,
                    lambda: output.poll() and stop.is_set(),
                    patching.variables(options, len(batch)),
                )  # fmt: skip
                if result.status != "successful":
                    return
                persist(lambda session, done=result: finish_batch(session, job_id, done))
            completed = True

    error = describe_error(job_id, run)

    def save(session: Session) -> None:
        output.save(session)
        job = session.get(Job, job_id)
        if result:
            store_run(session, job_id, result.stats, result.messages if options else None)
            session.flush()
        if error and started:
            interrupt(session, job, error)
        elif error:
            finish(session, job_id, error)
        elif result is None or result.status == "canceled" or not completed:
            end_early(session, job, result)
        elif result.status == "successful":
            finish(session, job_id)
        elif result.status == "timeout":
            finish(session, job_id, "Stopped, because it took too long.")
        elif not result.stats:
            finish(session, job_id, "Ansible stopped before it ran. See the output.")
        else:
            finish(session, job_id, "Some servers failed. See the output.")
        if result and not check_mode:
            enqueue(session, JobKind.COLLECT)

    persist(save)
    log.info("Job %s ended", job_id)
    return True


def end_early(session: Session, job: Job, result: RunResult | None) -> None:
    """End a run that was stopped, or a patch run with a batch that didn't succeed."""
    if result and result.status not in ("successful", "canceled"):
        if result.status == "timeout" or not result.stats:
            # An update may still be going on over there.
            interrupt(session, job, "A batch stopped halfway. See the output.")
            return
        waiting = select(JobHost.id).where(
            JobHost.job_id == job.id, JobHost.status == HostStatus.PLANNED
        )
        error = "A server failed."
        if session.scalar(waiting.limit(1)):
            error += " The servers after it were not touched."
        finish(session, job.id, error)
    elif job.end_at and now() >= job.end_at and not stop.is_set():
        error = "The end time was reached. The servers that were left were not touched."
        finish(session, job.id, error, JobStatus.CANCELLED)
    elif job.cancelled_by is None or stop.is_set():
        interrupt(session, job, "The worker was stopped before this job finished.")
    else:
        finish(session, job.id, status=JobStatus.CANCELLED)


def start_batch(session: Session, job_id: int, batch: list[str]) -> None:
    ids = select(Node.id).where(Node.name.in_(batch))
    session.execute(
        update(JobHost)
        .where(JobHost.job_id == job_id, JobHost.node_id.in_(ids))
        .values(status=HostStatus.RUNNING)
    )


def finish_batch(session: Session, job_id: int, result: RunResult) -> None:
    store_run(session, job_id, result.stats, result.messages)


# --- Threads -------------------------------------------------------------------


def describe_error(job_id: int, work: Callable[[], None]) -> str | None:
    try:
        work()
    except RunFailed as exc:
        return str(exc)
    except Exception as exc:
        # Log only the type: the message could contain data from a playbook.
        log.error("Job %s crashed with %s", job_id, type(exc).__name__)
        return f"Internal error ({type(exc).__name__})."
    return None


def persist(save: Callable[[Session], None]) -> None:
    """Save a job's result, however long the database is gone.

    If the worker is stopped first, recover() cleans up at the next start.
    """
    while True:
        try:
            with transaction() as session:
                save(session)
            return
        except OperationalError:
            log.warning("Result not saved yet, database not reachable")
            if stop.wait(5):
                return


def loop(work: Callable[[Settings], bool], settings: Settings) -> None:
    while not stop.is_set():
        try:
            if work(settings):
                continue
        except OperationalError as exc:
            log.warning("Database not reachable, retrying: %s", exc.orig)
        except Exception as exc:
            log.error("%s failed with %s", work.__name__, type(exc).__name__)
        stop.wait(POLL_SECONDS)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    settings = get_settings()
    persist(recover)
    log.info("Worker started with %s data", "mock" if settings.mock_data else "live")
    threads = [
        threading.Thread(target=loop, args=(work, settings))
        for work in (check_once, prepare_once, prepare_once, *[run_once] * settings.parallel_runs)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


if __name__ == "__main__":
    main()
