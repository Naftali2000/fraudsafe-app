"""Durable adaptive-model state (Phase 9, BACKEND-04).

One encrypted row holding the learned adaptive model, so weights corroborated by k=5 distinct
devices survive a restart and are shared by every instance — instead of living in a per-process
JSON file (which cannot span a fleet) or in the free-tier Redis cache (which has no persistence and
would silently lose them on a flush).

Revision ID: 0002_adaptive_state
Revises: 0001_initial_schema
Create Date: 2026-07-26
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_adaptive_state"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "adaptive_state",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("updated_at", sa.Float(), nullable=False, server_default="0"),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("adaptive_state")
