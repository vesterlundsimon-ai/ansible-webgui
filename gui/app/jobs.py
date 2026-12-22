"""The job queue. It lives in PostgreSQL, so no separate broker is needed."""

from datetime import timedelta

from sqlalchemy import delete, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import Job, JobKind, JobStatus, LoginFailure, LoginSession, Node, now


def enqueue(session: Session, kind: JobKind, requested_by: str | None = None) -> bool:
    """Queue a job. Returns False when one of this kind is already waiting or running."""
    statement = (
        insert(Job)
        .values(kind=kind, status=JobStatus.QUEUED, requested_by=requested_by, created_at=now())
        .on_conflict_do_nothing(
            index_elements=["kind"], index_where=text("status IN ('queued', 'running')")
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


def claim_next(session: Session) -> Job | None:
    job = session.scalar(
        select(Job)
        .where(Job.status == JobStatus.QUEUED)
        .order_by(Job.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if job:
        job.status, job.started_at = JobStatus.RUNNING, now()
    return job


def finish(session: Session, job_id: int, error: str | None = None) -> None:
    session.execute(
        update(Job)
        .where(Job.id == job_id)
        .values(
            status=JobStatus.FAILED if error else JobStatus.SUCCEEDED,
            finished_at=now(),
            error=error,
        )
    )


def mark_interrupted(session: Session) -> int:
    """Called when the only worker starts, so nothing can still be running."""
    result = session.execute(
        update(Job)
        .where(Job.status == JobStatus.RUNNING)
        .values(
            status=JobStatus.INTERRUPTED,
            finished_at=now(),
            error="The worker stopped before this job finished.",
        )
    )
    return result.rowcount


def clean_up(session: Session, history_days: int) -> None:
    current = now()
    session.execute(delete(LoginSession).where(LoginSession.expires_at < current))
    session.execute(delete(LoginFailure).where(LoginFailure.at < current - timedelta(days=1)))
    session.execute(
        delete(Job).where(Job.kind == JobKind.PING, Job.finished_at < current - timedelta(days=1))
    )
    session.execute(delete(Job).where(Job.finished_at < current - timedelta(days=history_days)))
