"""Live-Stand laufender Patchläufe (aktueller Schritt und Fortschritt)

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-24
"""
from alembic import op
import sqlalchemy as sa


revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('patch_runs') as b:
        b.add_column(sa.Column('step', sa.String(length=200), nullable=False, server_default=''))
        b.add_column(sa.Column('step_detail', sa.String(length=300), nullable=False, server_default=''))
        b.add_column(sa.Column('step_done', sa.Integer(), nullable=False, server_default='0'))
        b.add_column(sa.Column('step_total', sa.Integer(), nullable=False, server_default='0'))
        b.add_column(sa.Column('step_started_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('patch_runs') as b:
        for c in ('step_started_at', 'step_total', 'step_done', 'step_detail', 'step'):
            b.drop_column(c)
