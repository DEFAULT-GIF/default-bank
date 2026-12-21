"""add organization app bundle metadata

Revision ID: d6c9a1f3e4b5
Revises: d5b8f0e2c3a4
Create Date: 2026-12-21 20:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'd6c9a1f3e4b5'
down_revision: Union[str, None] = 'd5b8f0e2c3a4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('bundle_sha256', sa.String(length=64), nullable=False, server_default='')
        )
        batch_op.add_column(
            sa.Column('bundle_size_bytes', sa.Integer(), nullable=False, server_default='0')
        )
        batch_op.add_column(
            sa.Column('bundle_file_count', sa.Integer(), nullable=False, server_default='0')
        )
        batch_op.add_column(
            sa.Column('bundle_uploaded_by', sa.String(length=128), nullable=False, server_default='')
        )
        batch_op.add_column(sa.Column('bundle_uploaded_at', sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.drop_column('bundle_uploaded_at')
        batch_op.drop_column('bundle_uploaded_by')
        batch_op.drop_column('bundle_file_count')
        batch_op.drop_column('bundle_size_bytes')
        batch_op.drop_column('bundle_sha256')
