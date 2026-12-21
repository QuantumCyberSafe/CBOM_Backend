# QuantumCyberSafe: database design for the new modules (Phase 1 proposal, 2026-12-14)

All changes are **additive**: one new Alembic revision, `0002`, with new tables only. No existing table, column or row is altered or
deleted. `create_all` stays limited to dev/test on SQLite, as it is today. Production uses Alembic only.

## Existing tables (unchanged)

`tenants`, `users`, `audit_logs`, `scan_configurations`, `provider_configurations`, `credential_references`, `scan_jobs`,
`scan_status_history`, `provider_runs`, `discovered_resources`, `collection_errors`, `crypto_assets`, `findings`, `evidence_records`,
`ai_recommendations`, `cbom_records`, `report_records`. (`licenses` was dropped by migration 0007 when licence enforcement was removed.)

The following endpoints need **no** new table: connectors, CBOM, risk, TLS, crypto agility, dashboard statistics, reports and audit logs.
Each one is a view over the tables above.

## New tables

Conventions:
- Keys are UUID string primary keys (`UUIDPk`), with `created_at` from `Timestamped` and an `updated_at` column where rows change.
- Every tenant-owned row has `tenant_id → tenants.id ON DELETE CASCADE`, which is indexed.

### `migration_plans`
| Column | Type | Notes |
|---|---|---|
| id | uuid pk | |
| tenant_id | fk tenants, idx | |
| scan_id | fk scan_jobs **ON DELETE SET NULL**, nullable | The scan the plan was generated from. The plan survives scan retention. |
| name | varchar(200) | |
| status | varchar(20) | `draft` \| `approved` \| `in_progress` \| `closed`. Generation always creates `draft`. |
| source | varchar(30) | `deterministic` \| `groq` |
| mapping_version | varchar(30) | Version of the replacement table (D-6) |
| created_by | varchar(36) | |
| created_at / updated_at | timestamptz | |
| Index | (tenant_id, created_at desc) | |

### `migration_plan_items`
| Column | Type | Notes |
|---|---|---|
| id | uuid pk | |
| plan_id | fk migration_plans ON DELETE CASCADE, idx | |
| tenant_id | fk tenants, idx | Kept on child rows for direct tenant filtering |
| asset_id | varchar(40) | Stable engine asset id (not a foreign key: assets are per scan) |
| asset_name, provider, current_algorithm | text / varchar | Snapshot at generation time |
| recommended_algorithm | varchar(120) | From the D-6 mapping |
| rationale | text | Finding recommendation plus the standard reference |
| priority | varchar(20) | The existing finding severity. Nothing is re-rated. |
| finding_ids | json | Evidence links |
| status | varchar(20) | `planned` \| `in_progress` \| `verified` \| `not_verified`. **`verified` is set only when a later scan no longer shows the vulnerable algorithm on that asset**, never by a user click. |
| verified_scan_id | varchar(36) nullable | |
| Unique | (plan_id, asset_id) | |

### `security_policies`
| Column | Type | Notes |
|---|---|---|
| id | uuid pk | |
| tenant_id | fk, idx | |
| policy_key | varchar(80) | Catalogue key, e.g. `tls.min_version_1_2` |
| name, description, framework | varchar / text | From the catalogue |
| rule_ids | json | Existing finding rule ids this policy evaluates |
| enabled | bool | default true |
| mode | varchar(20) | `audit` (D-8) |
| catalogue_version | varchar(20) | |
| updated_by | varchar(36) | |
| created_at / updated_at | timestamptz | |
| Unique | (tenant_id, policy_key) | |

### `security_policy_versions` (change history; every PUT also writes an audit row)
`id`, `policy_id` (fk CASCADE), `tenant_id`, `version` (int), `enabled`, `mode`, `changed_by`, `changed_at`, unique (`policy_id`, `version`).

### `threat_advisories` (only if D-7 = database. Otherwise a versioned JSON catalogue file is loaded read-only.)
Global, not tenant-owned. Columns: `id`, `advisory_key` (unique), `title`, `summary`, `category`, `severity`, `cvss_score` (nullable),
`affected_algorithms` (json), `source` (publisher), `source_url`, `published_at`, `ingested_at`, `catalogue_version`.
Tenant impact is computed at read time against the tenant's assets.

### `customer_feedback`
| Column | Type | Notes |
|---|---|---|
| id | uuid pk | |
| tenant_id | fk tenants **nullable**, ON DELETE SET NULL | Public submissions have no tenant |
| name | varchar(120) | |
| role | varchar(120) nullable | |
| organisation | varchar(160) nullable | |
| category | varchar(40) | Allow-list |
| rating | smallint | CHECK 1–5 |
| comment | text | 10–2000 chars |
| status | varchar(20) | `pending_review` (default) \| `published` \| `rejected` |
| client_ip_hash | varchar(64) | SHA-256 with a server-side salt, for abuse control. The raw IP is never stored. |
| created_at | timestamptz, idx | |

### `contact_enquiries` (optional, D-10)
Only if you want enquiries persisted as well as emailed: `id`, `full_name`, `work_email`, `inquiry_type`, `message`, `delivery_status`
(`sent` \| `failed`), `provider_message_id`, `created_at`. The default proposal is **no persistence**, which matches today's behaviour.

## Deletion behaviour
- Tenant deletion cascades to every tenant-owned row, as it does today.
- Scan deletion and retention purging never delete migration plans (`SET NULL`).
- No soft deletes are added beyond the existing ones.
