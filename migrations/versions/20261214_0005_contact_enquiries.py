"""contact enquiries

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-14 16:30:00+00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'contact_enquiries',
        sa.Column('full_name', sa.String(length=120), nullable=False),
        sa.Column('work_email', sa.String(length=320), nullable=False),
        sa.Column('inquiry_type', sa.String(length=100), nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('delivery_status', sa.String(length=20), nullable=False),
        sa.Column('email_id', sa.String(length=120), nullable=True),
        sa.Column('delivered_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('submitter_ip_hash', sa.String(length=64), nullable=True),
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_contact_enquiries_work_email'), 'contact_enquiries', ['work_email'], unique=False)
    op.create_index(op.f('ix_contact_enquiries_delivery_status'), 'contact_enquiries', ['delivery_status'],
                    unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_contact_enquiries_delivery_status'), table_name='contact_enquiries')
    op.drop_index(op.f('ix_contact_enquiries_work_email'), table_name='contact_enquiries')
    op.drop_table('contact_enquiries')
