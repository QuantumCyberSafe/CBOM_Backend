"""PQC migration plans (additive: two new tables)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-14
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "migration_plans",
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("source", sa.String(length=30), nullable=False),
        sa.Column("mapping_version", sa.String(length=30), nullable=False),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scan_jobs.id"], name=op.f("fk_migration_plans_scan_id_scan_jobs"),
                                ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=op.f("fk_migration_plans_tenant_id_tenants"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_migration_plans")),
    )
    op.create_index(op.f("ix_migration_plans_tenant_id"), "migration_plans", ["tenant_id"], unique=False)
    op.create_index("ix_migration_plans_tenant_created", "migration_plans", ["tenant_id", "created_at"], unique=False)
    op.create_table(
        "migration_plan_items",
        sa.Column("plan_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.String(length=40), nullable=False),
        sa.Column("asset_name", sa.Text(), nullable=False),
        sa.Column("asset_type", sa.String(length=40), nullable=False),
        sa.Column("provider", sa.String(length=30), nullable=False),
        sa.Column("exposure", sa.String(length=20), nullable=False),
        sa.Column("current_algorithm", sa.String(length=120), nullable=True),
        sa.Column("cryptographic_purpose", sa.String(length=40), nullable=True),
        sa.Column("recommended_algorithm", sa.String(length=120), nullable=True),
        sa.Column("standard", sa.String(length=80), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("priority", sa.String(length=20), nullable=False),
        sa.Column("finding_ids", JSONType, nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(["plan_id"], ["migration_plans.id"],
                                name=op.f("fk_migration_plan_items_plan_id_migration_plans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=op.f("fk_migration_plan_items_tenant_id_tenants"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_migration_plan_items")),
        sa.UniqueConstraint("plan_id", "asset_id", name="uq_migration_plan_items_plan_asset"),
    )
    op.create_index(op.f("ix_migration_plan_items_plan_id"), "migration_plan_items", ["plan_id"], unique=False)
    op.create_index(op.f("ix_migration_plan_items_tenant_id"), "migration_plan_items", ["tenant_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_migration_plan_items_tenant_id"), table_name="migration_plan_items")
    op.drop_index(op.f("ix_migration_plan_items_plan_id"), table_name="migration_plan_items")
    op.drop_table("migration_plan_items")
    op.drop_index("ix_migration_plans_tenant_created", table_name="migration_plans")
    op.drop_index(op.f("ix_migration_plans_tenant_id"), table_name="migration_plans")
    op.drop_table("migration_plans")
