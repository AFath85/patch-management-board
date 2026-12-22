"""Patchläufe (Ansible), Ankündigungen, Verknüpfung der Historie

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-22
"""
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'patch_runs',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('system_id', sa.Integer(), nullable=False),
        sa.Column('trigger', sa.String(length=20), nullable=False),
        sa.Column('requested_by', sa.String(length=255), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('scope', sa.String(length=20), nullable=False),
        sa.Column('reboot_policy', sa.String(length=20), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('window_start', sa.DateTime(timezone=True), nullable=True),
        sa.Column('not_after', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('snapshot_name', sa.String(length=40), nullable=False),
        sa.Column('snapshot_node', sa.String(length=120), nullable=False),
        sa.Column('snapshot_vmid', sa.Integer(), nullable=True),
        sa.Column('snapshot_deleted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('packages_changed', sa.Integer(), nullable=False),
        sa.Column('rebooted', sa.Boolean(), nullable=False),
        sa.Column('reboot_pending', sa.Boolean(), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('log', sa.Text(), nullable=False),
        sa.Column('log_sha256', sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(['system_id'], ['systems.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_patch_runs_status', 'patch_runs', ['status'], unique=False)
    op.create_index(op.f('ix_patch_runs_system_id'), 'patch_runs', ['system_id'], unique=False)
    with op.batch_alter_table('systems') as b:
        b.add_column(sa.Column('announced_window_start', sa.DateTime(timezone=True), nullable=True))
    with op.batch_alter_table('patch_history') as b:
        b.add_column(sa.Column('patch_run_id', sa.Integer(), nullable=True))
        b.create_foreign_key('fk_patch_history_run', 'patch_runs', ['patch_run_id'], ['id'], ondelete='SET NULL')


def downgrade() -> None:
    with op.batch_alter_table('patch_history') as b:
        b.drop_constraint('fk_patch_history_run', type_='foreignkey')
        b.drop_column('patch_run_id')
    with op.batch_alter_table('systems') as b:
        b.drop_column('announced_window_start')
    op.drop_index(op.f('ix_patch_runs_system_id'), table_name='patch_runs')
    op.drop_index('ix_patch_runs_status', table_name='patch_runs')
    op.drop_table('patch_runs')
