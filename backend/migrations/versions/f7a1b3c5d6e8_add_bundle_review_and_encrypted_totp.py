"""add app bundle review fields and widen encrypted totp secret

Revision ID: f7a1b3c5d6e8
Revises: d6c9a1f3e4b5
Create Date: 2026-12-22 05:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'f7a1b3c5d6e8'
down_revision: Union[str, None] = 'd6c9a1f3e4b5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('bundle_status', sa.String(length=16), nullable=False, server_default='')
        )
        batch_op.add_column(
            sa.Column('bundle_approved_by', sa.String(length=128), nullable=False, server_default='')
        )
        batch_op.add_column(sa.Column('bundle_approved_at', sa.DateTime(), nullable=True))
        batch_op.add_column(
            sa.Column('bundle_review_note', sa.Text(), nullable=False, server_default='')
        )
        batch_op.add_column(
            sa.Column(
                'bundle_scan_summary',
                sa.JSON(),
                nullable=False,
                server_default=sa.text("'{}'"),
            )
        )
    # Existing uploads were never reviewed. Hold them until a second admin approves.
    op.execute(
        "UPDATE organization_apps SET bundle_status = 'pending' WHERE bundle_sha256 <> ''"
    )
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.alter_column(
            'totp_secret',
            existing_type=sa.String(length=64),
            type_=sa.String(length=255),
            existing_nullable=True,
        )


def downgrade() -> None:
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.alter_column(
            'totp_secret',
            existing_type=sa.String(length=255),
            type_=sa.String(length=64),
            existing_nullable=True,
        )
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.drop_column('bundle_scan_summary')
        batch_op.drop_column('bundle_review_note')
        batch_op.drop_column('bundle_approved_at')
        batch_op.drop_column('bundle_approved_by')
        batch_op.drop_column('bundle_status')
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.alter_column(
            'totp_secret',
            existing_type=sa.String(length=64),
            type_=sa.String(length=64),
            existing_nullable=True,
        )
