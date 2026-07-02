"""Add submitted_techniques table

Revision ID: 4a1b2c3d4e5f
Revises: 26989d525f16
Create Date: 2026-06-13 21:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '4a1b2c3d4e5f'
down_revision: Union[str, Sequence[str], None] = '26989d525f16'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'submitted_techniques',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('submitted_at', sa.DateTime(), nullable=True),
        sa.Column('submitter_name', sa.String(length=255), nullable=False),
        sa.Column('submitter_email', sa.String(length=255), nullable=False),
        sa.Column('technique_json', sa.JSON(), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=True),
        sa.Column('reviewer_notes', sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_submitted_techniques_id'), 'submitted_techniques', ['id'], unique=False)
    op.create_index(op.f('ix_submitted_techniques_status'), 'submitted_techniques', ['status'], unique=False)
    op.create_index(op.f('ix_submitted_techniques_submitted_at'), 'submitted_techniques', ['submitted_at'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_submitted_techniques_submitted_at'), table_name='submitted_techniques')
    op.drop_index(op.f('ix_submitted_techniques_status'), table_name='submitted_techniques')
    op.drop_index(op.f('ix_submitted_techniques_id'), table_name='submitted_techniques')
    op.drop_table('submitted_techniques')
