from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, false, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def now() -> datetime:
    return datetime.now(UTC)


class Role(StrEnum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


class JobStatus(StrEnum):
    # A playbook run is first prepared, so that its exact hosts can be confirmed.
    REQUESTED = "requested"
    PREPARING = "preparing"
    READY = "ready"
    EXPIRED = "expired"

    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"


class JobKind(StrEnum):
    PING = "ping"
    COLLECT = "collect"
    PLAYBOOK = "playbook"


# The page of a job in one of these states keeps refreshing itself.
ACTIVE = (JobStatus.REQUESTED, JobStatus.PREPARING, JobStatus.QUEUED, JobStatus.RUNNING)


SEVERITIES = ("critical", "important", "moderate", "low")
SEVERITY_RANK = {"critical": 4, "important": 3, "moderate": 2, "low": 1}


class Base(DeclarativeBase):
    type_annotation_map = {
        datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB,
        list[str]: JSONB,
        list[dict[str, Any]]: JSONB,
    }


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('viewer', 'operator', 'admin')", name="users_role"),
        Index("users_username_lower", text("lower(username)"), unique=True),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str]
    password_hash: Mapped[str]
    role: Mapped[str]
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_login_at: Mapped[datetime | None]


class LoginSession(Base):
    __tablename__ = "sessions"

    # SHA-256 of the cookie value, so a leaked database can't be used to log in.
    token_hash: Mapped[str] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str]
    created_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime]
    user: Mapped[User] = relationship(lazy="joined", innerjoin=True)


class LoginFailure(Base):
    __tablename__ = "login_failures"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str]
    ip: Mapped[str] = mapped_column(index=True)
    at: Mapped[datetime] = mapped_column(default=now, index=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(default=now, index=True)
    actor: Mapped[str]
    action: Mapped[str]
    detail: Mapped[str] = mapped_column(default="")
    ip: Mapped[str] = mapped_column(default="")


class Node(Base):
    __tablename__ = "nodes"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    groups: Mapped[list[str]] = mapped_column(default=list)
    # False when the server has been removed from the inventory.
    active: Mapped[bool] = mapped_column(default=True)

    online: Mapped[bool | None]
    online_checked_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]

    # last_check_at is the last successful collection. check_error describes the
    # latest attempt and is null when that attempt succeeded.
    last_check_at: Mapped[datetime | None]
    check_error: Mapped[str | None]

    os_name: Mapped[str | None]
    os_version: Mapped[str | None]
    kernel: Mapped[str | None]

    # Null means unknown, which is different from zero.
    pending_updates: Mapped[int | None]
    security_advisories: Mapped[int | None]
    worst_severity: Mapped[str | None]
    updates_error: Mapped[str | None]
    repo_warnings: Mapped[list[str]] = mapped_column(default=list)
    newest_advisory_at: Mapped[datetime | None]
    reboot_required: Mapped[bool | None]
    reboot_reasons: Mapped[list[str]] = mapped_column(default=list)

    updates: Mapped[list[dict[str, Any]]] = mapped_column(default=list, deferred=True)
    advisories: Mapped[list[dict[str, Any]]] = mapped_column(default=list, deferred=True)


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (
        # At most one waiting or running check of each kind.
        Index(
            "jobs_one_open_per_kind",
            "kind",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running') AND kind <> 'playbook'"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str]
    status: Mapped[str] = mapped_column(default=JobStatus.QUEUED)
    # Null for scheduled jobs.
    requested_by: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=now, server_default=func.now())
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    error: Mapped[str | None]

    # The rest is used only by playbook runs.
    playbook: Mapped[str | None]
    check_mode: Mapped[bool] = mapped_column(default=False, server_default=false())
    # What the user ticked: {"groups": [...], "hosts": [...]}
    selection: Mapped[dict[str, Any] | None]
    # SHA-256 of the whole Ansible folder at confirmation. The run stops if it differs.
    digest: Mapped[str | None]
    # The playbook as it was, for the history.
    source: Mapped[str | None] = mapped_column(deferred=True)
    # When the exact list of servers was ready to be confirmed.
    ready_at: Mapped[datetime | None]
    confirmed_at: Mapped[datetime | None]
    cancelled_by: Mapped[str | None]
    # Only for patching: {"updates": ..., "reboot": ..., "size": ..., "first": ...}
    options: Mapped[dict[str, Any] | None]
    # Don't start before, and start no new batch after. Null means at once, and no limit.
    start_at: Mapped[datetime | None]
    end_at: Mapped[datetime | None]
    schedule_id: Mapped[int | None] = mapped_column(
        ForeignKey("schedules.id", ondelete="SET NULL"), index=True
    )
    schedule: Mapped["Schedule | None"] = relationship()

    hosts: Mapped[list["JobHost"]] = relationship(
        back_populates="job", cascade="all, delete-orphan", passive_deletes=True
    )


class Schedule(Base):
    """Patching that repeats. An admin approves the exact servers once."""

    __tablename__ = "schedules"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    # Exact names. A server that joins a group later is not added.
    hosts: Mapped[list[str]]
    options: Mapped[dict[str, Any]]
    # Local time, in the time zone of the GUI. The date also decides the weekday.
    first_date: Mapped[date]
    start_time: Mapped[str]
    every_weeks: Mapped[int]
    window: Mapped[int]

    enabled: Mapped[bool] = mapped_column(default=False)
    approved_by: Mapped[str | None]
    approved_at: Mapped[datetime | None]
    pause_reason: Mapped[str | None]
    next_at: Mapped[datetime | None]


class HostStatus(StrEnum):
    PLANNED = "planned"
    EXCLUDED = "excluded"  # Left out by the preview. Never locked or touched.
    RUNNING = "running"
    OK = "ok"
    CHANGED = "changed"
    FAILED = "failed"
    UNREACHABLE = "unreachable"
    SKIPPED = "skipped"  # The run ended before it got to this server.
    UNKNOWN = "unknown"  # The run was interrupted while it worked on this server.


class JobHost(Base):
    __tablename__ = "job_hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    status: Mapped[str]
    message: Mapped[str] = mapped_column(default="")
    # Ansible's own counts: ok, changed, failures, ...
    stats: Mapped[dict[str, Any] | None]
    # Only for patching: what the preview found, and when it is this server's turn.
    plan: Mapped[dict[str, Any] | None]
    batch: Mapped[int | None]
    at: Mapped[datetime] = mapped_column(default=now)
    node: Mapped[Node] = relationship()
    job: Mapped[Job] = relationship(back_populates="hosts")


class HostLock(Base):
    """While a row exists, no other playbook run can start on that server."""

    __tablename__ = "host_locks"

    # The primary key is what makes two locks on one server impossible.
    node_id: Mapped[int] = mapped_column(
        ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True, autoincrement=False
    )
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id"), index=True)
    locked_at: Mapped[datetime] = mapped_column(default=now)


class JobOutput(Base):
    __tablename__ = "job_output"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), index=True)
    text: Mapped[str]


class Playbook(Base):
    """What the worker found in ansible/playbooks. The web container can't read that folder."""

    __tablename__ = "playbooks"

    name: Mapped[str] = mapped_column(primary_key=True)
    title: Mapped[str]
    description: Mapped[str]
    hosts: Mapped[str]
    # Things to know before running it, such as tasks that ignore check mode.
    warnings: Mapped[list[str]] = mapped_column(default=list)
    # Why it can't run from the GUI, or null.
    problem: Mapped[str | None]
