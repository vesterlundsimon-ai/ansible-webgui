"""The job queue. It lives in PostgreSQL, so no separate broker is needed."""

from datetime import datetime, timedelta

from sqlalchemy import delete, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import (
    HostLock,
    HostStatus,
    Job,
    JobHost,
    JobKind,
    JobStatus,
    LoginFailure,
    LoginSession,
    Node,
    now,
)

CHECKS = (JobKind.PING, JobKind.COLLECT)
CONFIRM_WITHIN = timedelta(minutes=15)
# Any constant works. It makes workers choose runs one after the other.
CLAIM_LOCK = 7_201_001


# --- Status checks -----------------------------------------------------------


def enqueue(session: Session, kind: JobKind, requested_by: str | None = None) -> bool:
    """Queue a check. Returns False when one of this kind is already waiting or running."""
    statement = (
        insert(Job)
        .values(kind=kind, status=JobStatus.QUEUED, requested_by=requested_by, created_at=now())
        .on_conflict_do_nothing(
            index_elements=["kind"],
            index_where=text("status IN ('queued', 'running') AND kind <> 'playbook'"),
        )
        .returning(Job.id)
    )
    return session.scalar(statement) is not None


def enqueue_if_due(session: Session, kind: JobKind, interval_seconds: int) -> bool:
    last = session.scalar(
        select(Job.created_at).where(Job.kind == kind).order_by(Job.created_at.desc()).limit(1)
    )
    if last and now() - last < timedelta(seconds=interval_seconds):
        return False
    return enqueue(session, kind)


def enqueue_for_new_nodes(session: Session) -> bool:
    """Don't let a newly added server wait hours for the next scheduled full check."""
    never_tried = select(Node.id).where(
        Node.active, Node.last_check_at.is_(None), Node.check_error.is_(None)
    )
    if session.scalar(never_tried.limit(1)) is None:
        return False
    return enqueue(session, JobKind.COLLECT)


def claim_check(session: Session) -> Job | None:
    return _claim(session, JobStatus.QUEUED, JobStatus.RUNNING, Job.kind.in_(CHECKS))


def _claim(session: Session, old: JobStatus, new: JobStatus, *conditions) -> Job | None:
    job = session.scalar(
        select(Job)
        .where(Job.status == old, *conditions)
        .order_by(Job.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if job:
        job.status, job.started_at = new, now()
    return job


# --- Playbook runs -----------------------------------------------------------


def claim_preparation(session: Session) -> Job | None:
    job = _claim(session, JobStatus.REQUESTED, JobStatus.PREPARING)
    if job:
        job.started_at = None  # It has not started on any server yet.
    return job


def confirm(
    session: Session, job: Job, start_at: datetime | None = None, end_at: datetime | None = None
) -> bool:
    """Queue a prepared run. Returns False when it is too late or already done."""
    result = session.execute(
        update(Job)
        .where(
            Job.id == job.id,
            Job.status == JobStatus.READY,
            Job.ready_at > now() - CONFIRM_WITHIN,
        )
        .values(status=JobStatus.QUEUED, confirmed_at=now(), start_at=start_at, end_at=end_at)
    )
    return result.rowcount == 1


def claim_run(session: Session) -> Job | None:
    """Start the oldest run whose servers are all free, and lock those servers."""
    session.execute(select(func.pg_advisory_xact_lock(CLAIM_LOCK)))
    blocked = set(session.scalars(select(HostLock.node_id)))
    waiting = session.scalars(
        select(Job)
        .where(
            Job.kind == JobKind.PLAYBOOK,
            Job.status == JobStatus.QUEUED,
            or_(Job.start_at.is_(None), Job.start_at <= now()),
        )
        .order_by(func.greatest(Job.confirmed_at, Job.start_at), Job.id)
        .with_for_update()
    ).all()
    for job in waiting:
        if job.end_at and job.end_at <= now():
            # For example because the GUI was down, or the servers were in use.
            job.status, job.finished_at = JobStatus.FAILED, now()
            job.error = "Nothing was run, because the end time passed before it could start."
            _settle_hosts(session, job.id, HostStatus.SKIPPED)
            continue
        planned = (JobHost.job_id == job.id, JobHost.status == HostStatus.PLANNED)
        nodes = set(session.scalars(select(JobHost.node_id).where(*planned)))
        if nodes and nodes.isdisjoint(blocked):
            session.add_all(HostLock(node_id=node_id, job_id=job.id) for node_id in nodes)
            job.status, job.started_at = JobStatus.RUNNING, now()
            if job.options is None:  # Patching marks its servers batch by batch.
                session.execute(update(JobHost).where(*planned).values(status=HostStatus.RUNNING))
            return job
        # Later runs may not overtake this one on the same servers.
        blocked |= nodes
    return None


def release_hosts(session: Session, job_id: int, *conditions) -> int:
    return session.execute(delete(HostLock).where(HostLock.job_id == job_id, *conditions)).rowcount


def cancel(session: Session, job: Job, username: str) -> bool:
    """Stop a run. One that is already running is stopped by the worker."""
    waiting = (JobStatus.REQUESTED, JobStatus.PREPARING, JobStatus.READY, JobStatus.QUEUED)
    result = session.execute(
        update(Job)
        .where(Job.id == job.id, Job.kind == JobKind.PLAYBOOK, Job.status.in_(waiting))
        .values(status=JobStatus.CANCELLED, cancelled_by=username, finished_at=now())
    )
    if result.rowcount:
        return True
    result = session.execute(
        update(Job)
        .where(
            Job.id == job.id,
            Job.kind == JobKind.PLAYBOOK,
            Job.status == JobStatus.RUNNING,
            Job.cancelled_by.is_(None),
        )
        .values(cancelled_by=username)
    )
    return result.rowcount == 1


# --- Finishing and cleaning up -----------------------------------------------


def finish(
    session: Session, job_id: int, error: str | None = None, status: JobStatus | None = None
) -> None:
    status = status or (JobStatus.FAILED if error else JobStatus.SUCCEEDED)
    session.execute(
        update(Job)
        .where(Job.id == job_id, Job.status == JobStatus.RUNNING)
        .values(status=status, finished_at=now(), error=error)
    )
    interrupted = status == JobStatus.INTERRUPTED
    _settle_hosts(session, job_id, HostStatus.UNKNOWN if interrupted else HostStatus.SKIPPED)
    if not interrupted:
        release_hosts(session, job_id)


def _settle_hosts(session: Session, job_id: int, unfinished: HostStatus) -> None:
    """Give a final status to the servers that have none yet."""
    for old, new in (
        (HostStatus.RUNNING, unfinished),
        (HostStatus.PLANNED, HostStatus.SKIPPED),
    ):
        session.execute(
            update(JobHost)
            .where(JobHost.job_id == job_id, JobHost.status == old)
            .values(status=new, at=now())
        )


def interrupt(session: Session, job: Job, reason: str) -> None:
    """End a job that stopped halfway.

    After a real run nobody knows which tasks finished, so the servers it was
    working on stay locked until an admin has looked at them.
    """
    finish(session, job.id, reason, JobStatus.INTERRUPTED)
    if job.check_mode:
        release_hosts(session, job.id)
    else:
        done = select(JobHost.node_id).where(
            JobHost.job_id == job.id, JobHost.status != HostStatus.UNKNOWN
        )
        release_hosts(session, job.id, HostLock.node_id.in_(done))


def recover(session: Session) -> None:
    """Called when the only worker starts, so nothing can still be running."""
    for job in session.scalars(select(Job).where(Job.status == JobStatus.RUNNING)).all():
        interrupt(session, job, "The worker stopped before this job finished.")
    session.execute(
        update(Job).where(Job.status == JobStatus.PREPARING).values(status=JobStatus.REQUESTED)
    )


def clean_up(session: Session, history_days: int) -> None:
    current = now()
    session.execute(delete(LoginSession).where(LoginSession.expires_at < current))
    session.execute(delete(LoginFailure).where(LoginFailure.at < current - timedelta(days=1)))
    session.execute(
        update(Job)
        .where(Job.status == JobStatus.READY, Job.ready_at < current - CONFIRM_WITHIN)
        .values(status=JobStatus.EXPIRED, finished_at=current)
    )
    # Online checks, and runs that never started, are not worth keeping.
    session.execute(
        delete(Job).where(
            or_(
                Job.kind == JobKind.PING,
                Job.status == JobStatus.EXPIRED,
                (Job.status == JobStatus.CANCELLED) & Job.confirmed_at.is_(None),
            ),
            Job.finished_at < current - timedelta(days=1),
        )
    )
    session.execute(
        delete(Job).where(
            Job.finished_at < current - timedelta(days=history_days),
            Job.id.not_in(select(HostLock.job_id)),
        )
    )
