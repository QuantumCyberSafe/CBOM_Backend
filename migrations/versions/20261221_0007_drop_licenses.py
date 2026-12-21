"""drop licenses: licence-key enforcement was removed from the product

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-21 10:00:00+00:00

Upgrade drops the ``licenses`` table (stored licence keys and entitlements). Downgrade recreates the empty
table exactly as in 0001 so older code can start; previously stored licence rows are not restored.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('licenses', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_licenses_tenant_id'))
    op.drop_table('licenses')


def downgrade() -> None:
    op.create_table('licenses',
    sa.Column('tenant_id', sa.String(length=36), nullable=False),
    sa.Column('license_id', sa.String(length=80), nullable=False),
    sa.Column('plan', sa.String(length=20), nullable=False),
    sa.Column('licensee', sa.String(length=200), nullable=False),
    sa.Column('issued_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('features', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('max_users', sa.Integer(), nullable=True),
    sa.Column('max_scans_per_month', sa.Integer(), nullable=True),
    sa.Column('max_targets_per_scan', sa.Integer(), nullable=True),
    sa.Column('license_key', sa.Text(), nullable=False),
    sa.Column('active', sa.Boolean(), nullable=False),
    sa.Column('activated_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('activated_by', sa.String(length=36), nullable=True),
    sa.Column('last_validated_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], name=op.f('fk_licenses_tenant_id_tenants'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_licenses'))
    )
    with op.batch_alter_table('licenses', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_licenses_tenant_id'), ['tenant_id'], unique=False)
