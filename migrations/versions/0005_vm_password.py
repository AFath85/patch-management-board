"""Versiegeltes Passwort für verschlüsselte VMware-VMs je System

Revision ID: 0005
Revises: 0003
Create Date: 2026-12-22
"""
from alembic import op
import sqlalchemy as sa


revision = '0005'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('systems') as b:
        b.add_column(sa.Column('vm_password_sealed', sa.Text(), nullable=False, server_default=''))


def downgrade() -> None:
    with op.batch_alter_table('systems') as b:
        b.drop_column('vm_password_sealed')
