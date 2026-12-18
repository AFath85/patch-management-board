"""Patch-Steuerung: Patch-Klasse, Wartungsfenster, Sperrzeiten, Patch-Historie

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-18
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'maintenance_windows',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('weekdays', sa.String(length=20), nullable=False),
        sa.Column('start_time', sa.String(length=5), nullable=False),
        sa.Column('duration_minutes', sa.Integer(), nullable=False),
        sa.Column('active', sa.Boolean(), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name'),
    )
    op.create_table(
        'change_freezes',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('start_date', sa.Date(), nullable=False),
        sa.Column('end_date', sa.Date(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'patch_history',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('system_id', sa.Integer(), nullable=False),
        sa.Column('ts', sa.DateTime(timezone=True), nullable=False),
        sa.Column('source', sa.String(length=20), nullable=False),
        sa.Column('transaction_key', sa.String(length=120), nullable=False),
        sa.Column('action', sa.String(length=20), nullable=False),
        sa.Column('package', sa.String(length=255), nullable=False),
        sa.Column('source_package', sa.String(length=255), nullable=False),
        sa.Column('old_version', sa.String(length=255), nullable=False),
        sa.Column('new_version', sa.String(length=255), nullable=False),
        sa.Column('requested_by', sa.String(length=255), nullable=False),
        sa.Column('command', sa.Text(), nullable=False),
        sa.Column('via_portal', sa.Boolean(), nullable=False),
        sa.Column('imported_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['system_id'], ['systems.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('system_id', 'transaction_key', 'package', 'action', name='uq_patch_history'),
    )
    op.create_index('ix_patch_history_system_ts', 'patch_history', ['system_id', 'ts'], unique=False)

    with op.batch_alter_table('systems') as b:
        b.add_column(sa.Column('patch_class', sa.String(length=20), nullable=False, server_default='manuell'))
        b.add_column(sa.Column('maintenance_window_id', sa.Integer(), nullable=True))
        b.add_column(sa.Column('patch_scope', sa.String(length=20), nullable=False, server_default='sicherheit'))
        b.add_column(sa.Column('reboot_policy', sa.String(length=20), nullable=False, server_default='ankuendigen'))
        b.add_column(sa.Column('approval_required', sa.Boolean(), nullable=False, server_default=sa.true()))
        b.add_column(sa.Column('snapshot_before', sa.Boolean(), nullable=False, server_default=sa.false()))
        b.add_column(sa.Column('proxmox_vmid', sa.Integer(), nullable=True))
        b.add_column(sa.Column('patch_hooks', sa.String(length=255), nullable=False, server_default=''))
        b.add_column(sa.Column('notify_emails', sa.Text(), nullable=False, server_default=''))
        b.add_column(sa.Column('notify_lead_hours', sa.Integer(), nullable=False, server_default='24'))
        b.add_column(sa.Column('installed_snapshot', sa.Text(), nullable=False, server_default=''))
        b.create_foreign_key('fk_systems_maintenance_window', 'maintenance_windows',
                             ['maintenance_window_id'], ['id'], ondelete='SET NULL')


def downgrade() -> None:
    with op.batch_alter_table('systems') as b:
        b.drop_constraint('fk_systems_maintenance_window', type_='foreignkey')
        for col in ('installed_snapshot', 'notify_lead_hours', 'notify_emails', 'patch_hooks', 'proxmox_vmid',
                    'snapshot_before', 'approval_required', 'reboot_policy', 'patch_scope',
                    'maintenance_window_id', 'patch_class'):
            b.drop_column(col)
    op.drop_index('ix_patch_history_system_ts', table_name='patch_history')
    op.drop_table('patch_history')
    op.drop_table('change_freezes')
    op.drop_table('maintenance_windows')
