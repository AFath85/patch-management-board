"""Ansible-Konfiguration im Portal bearbeiten (Versionen) und verwendetes Playbook je Patchlauf

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-30
"""
from alembic import op
import sqlalchemy as sa


revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'ansible_config_versions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_by', sa.String(length=255), nullable=False),
        sa.Column('comment', sa.String(length=500), nullable=False),
        sa.Column('playbook', sa.Text(), nullable=False),
        sa.Column('playbook_sha256', sa.String(length=64), nullable=False),
        sa.Column('base_sha256', sa.String(length=64), nullable=False),
        sa.Column('settings', sa.Text(), nullable=False),
    )
    with op.batch_alter_table('patch_runs') as b:
        b.add_column(sa.Column('playbook_sha256', sa.String(length=64), nullable=False, server_default=''))
        b.add_column(sa.Column('config_version_id', sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('patch_runs') as b:
        b.drop_column('config_version_id')
        b.drop_column('playbook_sha256')
    op.drop_table('ansible_config_versions')
