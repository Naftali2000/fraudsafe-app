"""Append-only audit trail for web-staged review labels (ops dashboard).

The operator dashboard's ONE write route stages labels on review-queue rows; every such
action lands here as an immutable row — who (token fingerprint + ip + request id), when,
what (verdict/family/status transition). No message content is ever stored (no new
retention), and no admin route deletes or edits rows, so a compromised admin token can
mislabel but cannot cover its tracks. Surfaced at export time by
`tools/review_queue.py export --show-audit`.

Revision ID: 0003_label_audit
Revises: 0002_adaptive_state
Create Date: 2026-08-16
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_label_audit"
down_revision = "0002_adaptive_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "label_audit",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("ts", sa.Float(), nullable=False, server_default="0"),
        sa.Column("queue_seq", sa.Integer(), nullable=False, index=True),
        sa.Column("action", sa.String(24), nullable=False),
        sa.Column("verdict", sa.String(16), nullable=True),
        sa.Column("family", sa.String(64), nullable=True),
        sa.Column("channel", sa.String(16), nullable=True),
        sa.Column("lang", sa.String(8), nullable=True),
        sa.Column("fp", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(8), nullable=False, server_default="web"),
        sa.Column("request_id", sa.String(40), nullable=True),
        sa.Column("ip", sa.String(48), nullable=True),
        sa.Column("token_fp", sa.String(16), nullable=True),
        sa.Column("prev_status", sa.String(24), nullable=True),
        sa.Column("new_status", sa.String(24), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("label_audit")
