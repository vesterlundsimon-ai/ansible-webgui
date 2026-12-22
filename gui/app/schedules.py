"""Planned patch runs: once at a chosen time, or again and again."""

from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import patching, security
from app.models import (
    ACTIVE,
    Job,
    JobKind,
    JobStatus,
    Role,
    Schedule,
    now,
)

# After this many hours no new batch is started.
WINDOWS = (1, 2, 3, 4, 6, 8)
EVERY_WEEKS = (1, 2, 4)
MAX_DAYS_AHEAD = 7


def parse_start(text: str, zone: ZoneInfo) -> datetime:
    """Read the browser's date and time field. Raises ValueError with a readable reason."""
    try:
        local = datetime.strptime(text, "%Y-%m-%dT%H:%M").replace(tzinfo=zone)
    except ValueError:
        raise ValueError("Choose a date and time to start.") from None
    start = local.astimezone(UTC)
    if start.astimezone(zone).replace(tzinfo=None) != local.replace(tzinfo=None):
        raise ValueError("That time doesn't exist, because the clock changes then.")
    if start <= now():
        raise ValueError(f"The start time has already passed. Times are in {zone.key}.")
    if start > now() + timedelta(days=MAX_DAYS_AHEAD):
        raise ValueError(f"Choose a time within {MAX_DAYS_AHEAD} days, so the preview stays valid.")
    return start


def next_time(
    first: date, start: str, every_weeks: int, zone: ZoneInfo, after: datetime
) -> datetime:
    """The first moment of a schedule that is later than "after"."""
    step = timedelta(weeks=every_weeks)
    day = first + max(0, (after.astimezone(zone).date() - first) // step) * step
    while True:
        moment = datetime.combine(day, time.fromisoformat(start), zone).astimezone(UTC)
        if moment > after:
            return moment
        day += step


def upcoming(schedule: Schedule, zone: ZoneInfo, count: int = 3) -> list[datetime]:
    moments, after = [], now()
    for _ in range(count):
        after = next_time(
            schedule.first_date, schedule.start_time, schedule.every_weeks, zone, after
        )
        moments.append(after)
    return moments


def activate(schedule: Schedule, username: str, zone: ZoneInfo) -> None:
    """Approve a schedule, or resume one that was paused."""
    schedule.approved_by, schedule.approved_at = username, now()
    schedule.enabled, schedule.pause_reason = True, None
    schedule.next_at = upcoming(schedule, zone, 1)[0]


def pause(schedule: Schedule, reason: str) -> None:
    schedule.enabled, schedule.pause_reason, schedule.next_at = False, reason, None


def refresh(session: Session, zone: ZoneInfo) -> None:
    """At startup: TIMEZONE may have changed, so work out the coming times again."""
    for schedule in session.scalars(select(Schedule).where(Schedule.next_at > now())):
        schedule.next_at = upcoming(schedule, zone, 1)[0]


def run_due(session: Session, zone: ZoneInfo) -> None:
    """Pause schedules that went wrong, and start those whose time has come."""
    for schedule in session.scalars(select(Schedule).where(Schedule.enabled).with_for_update()):
        last = session.scalar(
            select(Job)
            .where(Job.schedule_id == schedule.id, Job.created_at > schedule.approved_at)
            .order_by(Job.id.desc())
            .limit(1)
        )
        if last and last.status in (JobStatus.FAILED, JobStatus.INTERRUPTED):
            pause(schedule, f"Job {last.id} didn't succeed. Look at it before you resume.")
            security.audit(session, "schedule", "schedule paused", schedule.name)
            continue
        if schedule.next_at > now():
            continue
        end = schedule.next_at + timedelta(hours=schedule.window)
        schedule.next_at = upcoming(schedule, zone, 1)[0]
        approver = security.find_user(session, schedule.approved_by)
        if approver is None or not approver.active or approver.role != Role.ADMIN:
            pause(schedule, f"{schedule.approved_by} approved this, but is no longer an admin.")
            security.audit(session, "schedule", "schedule paused", schedule.name)
        elif now() < end and not (last and last.status in ACTIVE):
            job = Job(
                kind=JobKind.PLAYBOOK,
                status=JobStatus.REQUESTED,
                requested_by=schedule.approved_by,
                playbook=patching.PLAYBOOK,
                selection={"groups": [], "hosts": schedule.hosts},
                options=schedule.options,
                schedule_id=schedule.id,
                end_at=end,
            )
            session.add(job)
            session.flush()
            security.audit(
                session, "schedule", "schedule started", f"{schedule.name}: job {job.id}"
            )
