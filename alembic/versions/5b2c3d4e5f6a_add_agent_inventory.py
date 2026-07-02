"""Add agent_inventory table

Revision ID: 5b2c3d4e5f6a
Revises: 4a1b2c3d4e5f
Create Date: 2026-06-14 20:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '5b2c3d4e5f6a'
down_revision: Union[str, Sequence[str], None] = '4a1b2c3d4e5f'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'agent_inventory',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('agent_id', sa.String(length=50), nullable=False),
        sa.Column('discovered_at', sa.DateTime(), nullable=True),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('framework', sa.String(length=50), nullable=True),
        sa.Column('model', sa.String(length=100), nullable=True),
        sa.Column('endpoint', sa.String(length=500), nullable=True),
        sa.Column('tools_detected', sa.JSON(), nullable=True),
        sa.Column('permission_scope', sa.String(length=20), nullable=True),
        sa.Column('data_access', sa.JSON(), nullable=True),
        sa.Column('exposure', sa.String(length=50), nullable=True),
        sa.Column('risk_rating', sa.String(length=20), nullable=True),
        sa.Column('discovery_method', sa.String(length=50), nullable=True),
        sa.Column('raw_metadata', sa.JSON(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('agent_id'),
    )
    op.create_index(op.f('ix_agent_inventory_id'), 'agent_inventory', ['id'], unique=False)
    op.create_index(op.f('ix_agent_inventory_agent_id'), 'agent_inventory', ['agent_id'], unique=False)
    op.create_index(op.f('ix_agent_inventory_discovered_at'), 'agent_inventory', ['discovered_at'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_agent_inventory_discovered_at'), table_name='agent_inventory')
    op.drop_index(op.f('ix_agent_inventory_agent_id'), table_name='agent_inventory')
    op.drop_index(op.f('ix_agent_inventory_id'), table_name='agent_inventory')
    op.drop_table('agent_inventory')
