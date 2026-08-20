"""Add devices.fp_hash — a stable Android device fingerprint for register-time dedup.

register_device() historically inserted a NEW row on every call, so a phone that
re-registered (reinstall, "clear data", or reconnecting to the server) piled up duplicate
device rows — the "same phone shown many times" problem. This column stores a peppered,
one-way hash of the device's ANDROID_ID, supplied by the Android shell already hashed so
the raw OS id never reaches the server (see security.fingerprint_hash). On register a
matching row is REUSED — its token is rotated and returned — instead of a new row being
created, so one phone maps to one device row across reinstall / update / clear-data.

Nullable + NON-unique on purpose: the PWA and pre-fingerprint installs send no fingerprint,
so many rows legitimately carry null; dedup is enforced in store.register_device, which
only ever matches a NON-empty hash.

Revision ID: 0004_device_fingerprint
Revises: 0003_label_audit
Create Date: 2026-08-20
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_device_fingerprint"
down_revision = "0003_label_audit"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("fp_hash", sa.String(length=64), nullable=True))
    op.create_index("ix_devices_fp_hash", "devices", ["fp_hash"])


def downgrade() -> None:
    op.drop_index("ix_devices_fp_hash", table_name="devices")
    op.drop_column("devices", "fp_hash")
