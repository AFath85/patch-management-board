"""Systemgruppen mit gemeinsamen Patch-Einstellungen

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-22
"""
from alembic import op
import sqlalchemy as sa


revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'system_groups',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('patch_class', sa.String(length=20), nullable=False),
        sa.Column('maintenance_window_id', sa.Integer(), nullable=True),
        sa.Column('patch_scope', sa.String(length=20), nullable=False),
        sa.Column('reboot_policy', sa.String(length=20), nullable=False),
        sa.Column('approval_required', sa.Boolean(), nullable=False),
        sa.Column('notify_emails', sa.Text(), nullable=False),
        sa.Column('notify_lead_hours', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['maintenance_window_id'], ['maintenance_windows.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name'),
    )
    with op.batch_alter_table('systems') as b:
        b.add_column(sa.Column('group_id', sa.Integer(), nullable=True))
        b.add_column(sa.Column('group_policy', sa.Boolean(), nullable=False, server_default=sa.false()))
        b.create_foreign_key('fk_systems_group', 'system_groups', ['group_id'], ['id'], ondelete='SET NULL')
        b.create_index('ix_systems_group_id', ['group_id'], unique=False)
    with op.batch_alter_table('patch_runs') as b:
        b.add_column(sa.Column('group_id', sa.Integer(), nullable=True))
        b.create_foreign_key('fk_patch_runs_group', 'system_groups', ['group_id'], ['id'], ondelete='SET NULL')
        b.create_index('ix_patch_runs_group_id', ['group_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('patch_runs') as b:
        b.drop_index('ix_patch_runs_group_id')
        b.drop_constraint('fk_patch_runs_group', type_='foreignkey')
        b.drop_column('group_id')
    with op.batch_alter_table('systems') as b:
        b.drop_index('ix_systems_group_id')
        b.drop_constraint('fk_systems_group', type_='foreignkey')
        b.drop_column('group_policy')
        b.drop_column('group_id')
    op.drop_table('system_groups')
