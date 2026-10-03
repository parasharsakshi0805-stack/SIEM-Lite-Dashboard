"""add alert lifecycle fields to anomalies and create incidents table

Revision ID: b3e9c4a17d02
Revises: a7d3f1c20e55
Create Date: 2026-10-03 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'b3e9c4a17d02'
down_revision: Union[str, Sequence[str], None] = 'a7d3f1c20e55'   # the Phase 1 migration
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- anomalies: lifecycle + link to an incident -----------------------
    # server_default='open' makes every EXISTING alert count as open.
    op.add_column('anomalies', sa.Column('status', sa.String(), nullable=True, server_default='open'))
    op.add_column('anomalies', sa.Column('assignee', sa.String(), nullable=True))
    op.add_column('anomalies', sa.Column('notes', sa.Text(), nullable=True))
    op.add_column('anomalies', sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('anomalies', sa.Column('incident_id', sa.Integer(), nullable=True))
    op.create_index(op.f('ix_anomalies_status'), 'anomalies', ['status'], unique=False)
    op.create_index(op.f('ix_anomalies_incident_id'), 'anomalies', ['incident_id'], unique=False)

    # --- the new incidents table -----------------------------------------
    op.create_table(
        'incidents',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('entity', sa.String(), nullable=True),
        sa.Column('source_ip', sa.String(), nullable=True),
        sa.Column('title', sa.String(), nullable=True),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('next_steps', sa.JSON(), nullable=True),
        sa.Column('severity', sa.String(), nullable=True),
        sa.Column('status', sa.String(), nullable=True),
        sa.Column('assignee', sa.String(), nullable=True),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('alert_count', sa.Integer(), nullable=True),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_incidents_id'), 'incidents', ['id'], unique=False)
    op.create_index(op.f('ix_incidents_entity'), 'incidents', ['entity'], unique=False)
    op.create_index(op.f('ix_incidents_source_ip'), 'incidents', ['source_ip'], unique=False)
    op.create_index(op.f('ix_incidents_severity'), 'incidents', ['severity'], unique=False)
    op.create_index(op.f('ix_incidents_status'), 'incidents', ['status'], unique=False)
    op.create_index(op.f('ix_incidents_last_seen'), 'incidents', ['last_seen'], unique=False)


def downgrade() -> None:
    op.drop_table('incidents')
    op.drop_index(op.f('ix_anomalies_incident_id'), table_name='anomalies')
    op.drop_index(op.f('ix_anomalies_status'), table_name='anomalies')
    op.drop_column('anomalies', 'incident_id')
    op.drop_column('anomalies', 'updated_at')
    op.drop_column('anomalies', 'notes')
    op.drop_column('anomalies', 'assignee')
    op.drop_column('anomalies', 'status')
