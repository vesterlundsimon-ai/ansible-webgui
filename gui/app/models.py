from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def now() -> datetime:
    return datetime.now(UTC)


class Role(StrEnum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


class JobKind(StrEnum):
    PING = "ping"
    COLLECT = "collect"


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
        # At most one waiting or running job of each kind.
        Index(
            "jobs_one_open_per_kind",
            "kind",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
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
    hosts: Mapped[list["JobHost"]] = relationship(
        back_populates="job", cascade="all, delete-orphan", passive_deletes=True
    )


class JobHost(Base):
    __tablename__ = "job_hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("jobs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), index=True)
    status: Mapped[str]
    message: Mapped[str] = mapped_column(default="")
    at: Mapped[datetime] = mapped_column(default=now)
    job: Mapped[Job] = relationship(back_populates="hosts")
