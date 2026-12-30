"""Parameter für Aufträge (z. B. welcher Snapshot gelöscht werden soll)

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-30
"""
from alembic import op
import sqlalchemy as sa


revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('jobs') as b:
        b.add_column(sa.Column('params', sa.Text(), nullable=False, server_default=''))


def downgrade() -> None:
    with op.batch_alter_table('jobs') as b:
        b.drop_column('params')
