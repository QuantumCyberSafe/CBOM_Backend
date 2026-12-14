"""customer feedback

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-14 12:00:00+00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'customer_feedback',
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('role', sa.String(length=120), nullable=True),
        sa.Column('organisation', sa.String(length=160), nullable=True),
        sa.Column('category', sa.String(length=80), nullable=False),
        sa.Column('rating', sa.Integer(), nullable=False),
        sa.Column('comment', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('verified', sa.Boolean(), nullable=False),
        sa.Column('helpful_count', sa.Integer(), nullable=False),
        sa.Column('submitter_ip_hash', sa.String(length=64), nullable=True),
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_customer_feedback_status'), 'customer_feedback', ['status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_customer_feedback_status'), table_name='customer_feedback')
    op.drop_table('customer_feedback')
