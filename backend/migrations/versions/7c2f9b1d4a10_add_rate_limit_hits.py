"""add rate limit hits

Revision ID: 7c2f9b1d4a10
Revises: e8cd85ea5813
Create Date: 2026-12-21 13:05:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '7c2f9b1d4a10'
down_revision: Union[str, None] = 'e8cd85ea5813'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'rate_limit_hits',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('bucket_key', sa.String(length=255), nullable=False),
        sa.Column('ts', sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('rate_limit_hits', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_rate_limit_hits_bucket_key'), ['bucket_key'], unique=False)
        batch_op.create_index(batch_op.f('ix_rate_limit_hits_ts'), ['ts'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('rate_limit_hits', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_rate_limit_hits_ts'))
        batch_op.drop_index(batch_op.f('ix_rate_limit_hits_bucket_key'))
    op.drop_table('rate_limit_hits')
