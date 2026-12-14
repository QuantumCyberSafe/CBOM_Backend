# QuantumCyberSafe M0: architecture and database foundation

**Status:** finished on 2026-12-14. Waiting for review; M1 has not started.
**Decisions applied:** the plan in `backend_implementation_plan.md` and the recommendations D-2, D-5…D-14 in `backend_gap_analysis.md`
(approved 2026-12-14).

**No change to:**
- API paths, methods, request/response schemas, status codes and roles.
- Calculations, findings, severities and PQ readiness.
- The database schema.
- Scanner behaviour.

## 1. Changed files

| File | Change |
|---|---|
| `app/api/v1/api.py` | **New.** `api_router` aggregates the auth, scans and dashboard routers, in the same order as before. New routers will be appended here. |
| `app/main.py` | Mounts `api_router` under `/api/v1` instead of three separate includes. OpenAPI title is now `QuantumCyberSafe CBOM API` (constant `APP_TITLE`); the description names QuantumCyberSafe.com. |
| `app/core/config.py` | `app_name` default changed to `QuantumCyberSafe CBOM Platform` |
| `app/__init__.py` | Docstring |
| `app/cbom/generator.py` | `TOOL_NAME = "QuantumCyberSafe CBOM Scanner"`, `TOOL_VENDOR = "QuantumCyberSafe"`. These appear in CBOM `metadata.tools` and in vulnerability `source` / `ratings`. |
| `app/reports/html.py` | The HTML report reuses `TOOL_NAME` (generator meta tag and footer) instead of its own copy of the string |
| `pyproject.toml` | `name = "quantumcybersafe-cbom"`, description. Nothing installs the project by name. |
| `.env.example`, `README.md`, `docs/*.md` | "QSafe" → "QuantumCyberSafe" in prose. Exceptions: historical records (`backend_gap_analysis_v1_2026-12-10.md`) and the D-13 decision row, which describes the rename itself. |
| `.gitignore`, `.dockerignore` | Added `*.p8`, `*.bak`, `*-validation.json`, `*.local.json` (and `*.zip` for Docker). Checked with `git check-ignore`: `.env`, `.env.bak-before-fix`, `qsafe-dev.db` and `snowflake-validation.json` are ignored; `.env.example` is not. No project file matches the new patterns. |
| `tests/integration/test_migrations.py` | The round trip moved into `_assert_round_trip`, still run on SQLite. New opt-in PostgreSQL variant (see §3). |
| `tests/integration/test_m0_foundation.py` | **New.** 2 tests: OpenAPI operations equal the module routers' operations (35); product name in OpenAPI, settings and CBOM tool metadata. |
| `tests/contract/snapshots/*.json` | Refreshed. Every difference is listed in §2. |
| `tests/contract/snapshots_pre_m0_branding/` | **New.** Copy of the previous `api_responses.json` and `openapi_schema.json`, kept for audit |
| `samples/output/*` | Regenerated with `scripts/run_offline_demo.py`: offline fixtures, real API, CBOM valid |

**Kept on purpose (D-13: internal identifiers):**
- the `qsafe:` CBOM property namespace
- `qsafe-summary/1.0` and `qsafe-findings/1.0`
- Celery task names
- `QSAFE_*` environment variables
- logger names
- the `managed_by="qsafe-ui"` connector marker
- the Docker image tag
- the SSH client banner `SSH-2.0-QSafeCBOM_1.0`, which the network scanner sends to scanned hosts and which can appear in their logs. Changing it alters wire behaviour; it can be renamed on request.

**Not renamed:** the demo fixture certificates use the subjects "QSafe Demo Corp" and "QSafe Demo Internal Root CA", and the GCP fixture has
`qsafe-demo-*` project ids. This is test data inside fixture certificates. Changing it means regenerating fixtures and the regression snapshot,
so it is left for a separate decision.

## 2. Router and snapshot verification

**Route table.** The route table and OpenAPI document were dumped before and after the change.
- `paths` and `components` are byte-identical.
- The only difference is that 3 framework placeholder entries (`_IncludedRouter`, one per `include_router` call) became 1.
- All 35 operations still resolve (401 without a token, never 404/405).

**Contract snapshot refresh.** The diff uses the harness's own comparator, old snapshot against new.

| Snapshot | Breaking | Explanation |
|---|---|---|
| api_responses | 396 | 390 tool name/vendor strings in the CBOM; OpenAPI `info.title` and `info.description`; 4 hashes of documents that contain the tool name (CBOM download, HTML report ×2, Swagger page). **Nothing else.** |
| auth_matrix, engine_behaviour, license_contract | 0 | |
| openapi_schema | 0 | |

The refresh also baselines 12 additive entries from earlier sessions that were never recorded: `keep_credentials` on the 9 provider schemas,
`/dashboard/overview`, `/system/status` and `/audit-logs`. They are now protected by the contract test as well.

## 3. Database foundation

- **No migration was added in M0.** The plan said "a 0002 skeleton extended per module". I changed that: each module adds its **own**
  additive revision (`0002_migration_plans`, `0003_policies`, …). Editing a revision after someone has applied it causes schema drift, and an
  empty revision would add nothing.
- **Opt-in PostgreSQL test:** `QSAFE_PG_TEST_URL=postgresql+psycopg://…/quantumcybersafe_test pytest tests/integration/test_migrations.py`.
  - It upgrades to head, checks for drift against the models, then downgrades to base.
  - Because it downgrades, it **refuses to run** against a database that already has tables.
  - Skipped by default. No PostgreSQL server is installed or running on this machine (no service, port 5432 closed), so it has **not** been executed yet.
- **Repository layer:** none is added, following the approved recommendation. New services use the session directly, like the existing ones.

## 4. Test results

| Run | Passed | Failed | Skipped |
|---|---|---|---|
| Baseline before M0 | 224 | 0 | 5 (live providers) |
| After M0 | 226 | 0 | 6 (5 live providers + the opt-in PostgreSQL migration test) |

New tests: 3, of which 2 run and 1 is opt-in (PostgreSQL).

## 5. Security notes found during M0 (action for you)

- **`qsafecbom/snowflake-validation.json` contains a plaintext Snowflake private key (PEM).**
  - It is now ignored by git and excluded from the Docker build context. The image never copied it: the Dockerfile copies only `app/`, `migrations/` and `alembic.ini`.
  - The file itself is untouched. Recommendation: move it out of the project folder, or delete it once validation is done, and rotate the key if the folder was ever shared or zipped.
  - `Downloads/qsafecbom.zip` exists and may contain it.
- `.env` and `.env.bak-before-fix` were already ignored by git (`.env.*`). The earlier note P-1 was stricter than necessary for `.gitignore`, but the second copy of the secrets is still worth deleting.
