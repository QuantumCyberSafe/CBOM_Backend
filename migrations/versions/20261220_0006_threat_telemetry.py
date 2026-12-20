"""threat telemetry: security events and threat detections

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-20 10:00:00+00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        'security_events',
        sa.Column('scan_id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('event_id', sa.String(length=40), nullable=False),
        sa.Column('provider', sa.String(length=20), nullable=False),
        sa.Column('source', sa.String(length=40), nullable=False),
        sa.Column('kind', sa.String(length=20), nullable=False),
        sa.Column('event_time', sa.DateTime(timezone=True), nullable=True),
        sa.Column('event_type', sa.String(length=200), nullable=True),
        sa.Column('classification', sa.String(length=30), nullable=True),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('actor', sa.String(length=300), nullable=True),
        sa.Column('source_ip', sa.String(length=64), nullable=True),
        sa.Column('outcome', sa.String(length=20), nullable=False),
        sa.Column('resource_id', sa.Text(), nullable=True),
        sa.Column('data', JSONType, nullable=False),
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(['scan_id'], ['scan_jobs.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('scan_id', 'event_id', name='uq_security_event_scan_event'),
    )
    op.create_index(op.f('ix_security_events_scan_id'), 'security_events', ['scan_id'], unique=False)
    op.create_index(op.f('ix_security_events_tenant_id'), 'security_events', ['tenant_id'], unique=False)
    op.create_index('ix_security_events_scan_time', 'security_events', ['scan_id', 'event_time'], unique=False)

    op.create_table(
        'threat_detections',
        sa.Column('scan_id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('detection_id', sa.String(length=20), nullable=False),
        sa.Column('detector_id', sa.String(length=40), nullable=False),
        sa.Column('classification', sa.String(length=30), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('category', sa.String(length=60), nullable=False),
        sa.Column('title', sa.String(length=400), nullable=False),
        sa.Column('provider', sa.String(length=20), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('event_count', sa.Integer(), nullable=False),
        sa.Column('data', JSONType, nullable=False),
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(['scan_id'], ['scan_jobs.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('scan_id', 'detection_id', name='uq_threat_detection_scan_detection'),
    )
    op.create_index(op.f('ix_threat_detections_scan_id'), 'threat_detections', ['scan_id'], unique=False)
    op.create_index(op.f('ix_threat_detections_tenant_id'), 'threat_detections', ['tenant_id'], unique=False)
    op.create_index(op.f('ix_threat_detections_classification'), 'threat_detections', ['classification'],
                    unique=False)
    op.create_index(op.f('ix_threat_detections_severity'), 'threat_detections', ['severity'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_threat_detections_severity'), table_name='threat_detections')
    op.drop_index(op.f('ix_threat_detections_classification'), table_name='threat_detections')
    op.drop_index(op.f('ix_threat_detections_tenant_id'), table_name='threat_detections')
    op.drop_index(op.f('ix_threat_detections_scan_id'), table_name='threat_detections')
    op.drop_table('threat_detections')
    op.drop_index('ix_security_events_scan_time', table_name='security_events')
    op.drop_index(op.f('ix_security_events_tenant_id'), table_name='security_events')
    op.drop_index(op.f('ix_security_events_scan_id'), table_name='security_events')
    op.drop_table('security_events')
