"""add is_demo flag to organization apps

Revision ID: a1b2c3d4e5f6
Revises: f7a1b3c5d6e8
Create Date: 2026-12-22 06:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'a1b2c3d4e5f6'
down_revision: Union[str, None] = 'f7a1b3c5d6e8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.add_column(
            sa.Column('is_demo', sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.drop_column('is_demo')
