"""Patching: options, preview and batches"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobs", sa.Column("ready_at", sa.DateTime(timezone=True)))
    op.add_column("jobs", sa.Column("options", postgresql.JSONB()))
    op.add_column("job_hosts", sa.Column("plan", postgresql.JSONB()))
    op.add_column("job_hosts", sa.Column("batch", sa.Integer()))
    op.execute("UPDATE jobs SET ready_at = created_at WHERE status = 'ready'")
    # A run that the upgrade interrupted must keep its servers locked.
    op.execute(
        "UPDATE job_hosts SET status = 'running' FROM jobs WHERE jobs.id = job_hosts.job_id "
        "AND jobs.status = 'running' AND job_hosts.status = 'planned'"
    )


def downgrade() -> None:
    op.execute("DELETE FROM job_hosts WHERE status = 'excluded'")
    op.execute("UPDATE job_hosts SET status = 'skipped' WHERE status IN ('running', 'unknown')")
    op.drop_column("job_hosts", "batch")
    op.drop_column("job_hosts", "plan")
    op.drop_column("jobs", "options")
    op.drop_column("jobs", "ready_at")
