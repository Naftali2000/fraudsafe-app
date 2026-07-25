"""Initial FraudSafe schema — the six stores that replace the JSON files.

Mirrors backend/repository.py exactly: identity and lookup keys are plaintext, indexed columns; every
personal or message-derived field lives in the Fernet-encrypted `payload` blob. Indexes on
devices.token_hash and the per-table device_id columns are what replace the JSON store's
full-list linear scans (P1-10).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-07-25
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "devices",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("token_hash", sa.String(128), nullable=True),
        sa.Column("family_id", sa.String(64), nullable=True),
        sa.Column("role", sa.String(16), nullable=True),
        sa.Column("created_at", sa.Float(), nullable=False, server_default="0"),
        sa.Column("token_issued_at", sa.Float(), nullable=True),
        sa.Column("training_capture_consent", sa.Boolean(), nullable=False,
                  server_default=sa.false()),
        sa.Column("consent_ts", sa.Float(), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_devices_token_hash", "devices", ["token_hash"])
    op.create_index("ix_devices_family_id", "devices", ["family_id"])

    op.create_table(
        "families",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("code", sa.String(16), nullable=False),
        sa.Column("head", sa.String(64), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_families_code", "families", ["code"])
    op.create_index("ix_families_head", "families", ["head"])

    op.create_table(
        "audit_log",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("verdict_id", sa.String(64), nullable=False),
        sa.Column("device_id", sa.String(64), nullable=True),
        # ISO-8601 text, not an epoch float: Verdict.created_at is a `str` (schema.py:80).
        sa.Column("created_at", sa.String(40), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_audit_log_verdict_id", "audit_log", ["verdict_id"])
    op.create_index("ix_audit_log_device_id", "audit_log", ["device_id"])

    op.create_table(
        "blocklist",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("device_id", sa.String(64), nullable=True),
        sa.Column("verdict_id", sa.String(64), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_blocklist_device_id", "blocklist", ["device_id"])

    op.create_table(
        "reports",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("device_id", sa.String(64), nullable=True),
        sa.Column("verdict_id", sa.String(64), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_reports_device_id", "reports", ["device_id"])

    op.create_table(
        "review_queue",
        sa.Column("seq", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("device_id", sa.String(64), nullable=True),
        sa.Column("review_status", sa.String(24), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
    )
    op.create_index("ix_review_queue_device_id", "review_queue", ["device_id"])
    op.create_index("ix_review_queue_review_status", "review_queue", ["review_status"])
    # The (status, device) pair purge_pending_for filters on.
    op.create_index("ix_review_queue_status_device", "review_queue",
                    ["review_status", "device_id"])


def downgrade() -> None:
    op.drop_table("review_queue")
    op.drop_table("reports")
    op.drop_table("blocklist")
    op.drop_table("audit_log")
    op.drop_table("families")
    op.drop_table("devices")
