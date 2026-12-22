"""Planned patch runs and schedules"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "schedules",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("hosts", postgresql.JSONB(), nullable=False),
        sa.Column("options", postgresql.JSONB(), nullable=False),
        sa.Column("first_date", sa.Date(), nullable=False),
        sa.Column("start_time", sa.String(), nullable=False),
        sa.Column("every_weeks", sa.Integer(), nullable=False),
        sa.Column("window", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("approved_by", sa.String()),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column("pause_reason", sa.String()),
        sa.Column("next_at", sa.DateTime(timezone=True)),
    )
    op.add_column("jobs", sa.Column("start_at", sa.DateTime(timezone=True)))
    op.add_column("jobs", sa.Column("end_at", sa.DateTime(timezone=True)))
    op.add_column("jobs", sa.Column("schedule_id", sa.Integer()))
    op.create_index("ix_jobs_schedule_id", "jobs", ["schedule_id"])
    op.create_foreign_key(
        "jobs_schedule_id_fkey", "jobs", "schedules", ["schedule_id"], ["id"], ondelete="SET NULL"
    )


def downgrade() -> None:
    # Without its start time, a planned run would start at once.
    op.execute("UPDATE jobs SET status = 'cancelled' WHERE status = 'queued' AND start_at > now()")
    op.drop_column("jobs", "schedule_id")
    op.drop_column("jobs", "end_at")
    op.drop_column("jobs", "start_at")
    op.drop_table("schedules")
