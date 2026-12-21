"""add organization apps

Revision ID: d5b8f0e2c3a4
Revises: c4a7e9d1b2f3
Create Date: 2026-12-21 18:00:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'd5b8f0e2c3a4'
down_revision: Union[str, None] = 'c4a7e9d1b2f3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'organization_apps',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('organization_id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=80), nullable=False),
        sa.Column('slug', sa.String(length=64), nullable=False),
        sa.Column('description', sa.String(length=500), nullable=False),
        sa.Column('embed_url', sa.String(length=2048), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('created_by', sa.String(length=128), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['organization_id'], ['organizations.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('organization_id', 'slug', name='uq_organization_apps_org_slug'),
    )
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f('ix_organization_apps_organization_id'), ['organization_id'], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table('organization_apps', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_organization_apps_organization_id'))
    op.drop_table('organization_apps')
