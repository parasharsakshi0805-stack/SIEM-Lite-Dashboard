"""add enrichment and notification tracking to incidents

Revision ID: c5a8d2e91f33
Revises: b3e9c4a17d02
Create Date: 2026-10-04 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c5a8d2e91f33'
down_revision: Union[str, Sequence[str], None] = 'b3e9c4a17d02'   # the Phase 2 migration
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('incidents', sa.Column('enrichment', sa.JSON(), nullable=True))
    op.add_column('incidents', sa.Column('notified_severity', sa.String(), nullable=True))
    op.add_column('incidents', sa.Column('notified_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column('incidents', 'notified_at')
    op.drop_column('incidents', 'notified_severity')
    op.drop_column('incidents', 'enrichment')
