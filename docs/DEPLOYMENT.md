# Deployment guide

Supported models, in order of preference:

1. **SaaS**, operated by the vendor (recommended). Customers never receive code or images.
2. **Private cloud**, a single-tenant deployment the vendor operates in the customer's cloud account.
3. **Self-hosted**: the customer runs the container image. Only the compiled
   application image is delivered. No sources, tests, docs or vendor scripts are included; the only
   fixtures shipped are the synthetic cloud fixtures used by Connectors "Try Sample Scan".

## Components

| Service | Command (`docker/entrypoint.sh`) | Notes |
|---|---|---|
| API | `api` | uvicorn, stateless, scale horizontally; put it behind a TLS-terminating reverse proxy or ingress |
| Worker | `worker` | Celery; runs collectors; needs network reach to the scan targets |
| Beat | `beat` | exactly one instance; daily retention purge |
| Migration | `migrate` | `alembic upgrade head`; run as a one-off job before each release |
| PostgreSQL 14+ | | managed service recommended (encryption at rest, backups, PITR) |
| Redis 6+ | | Celery broker/backend and shared rate-limit counters; require AUTH and TLS where possible |

## Production configuration

`ENVIRONMENT=production` makes the API **refuse to start** unless all of the following hold:

* `JWT_SECRET_KEY` is random and at least 32 characters, and `CREDENTIAL_ENCRYPTION_KEY` (a Fernet key) is set.
* `ENABLE_FIXTURE_PROVIDERS=false` (fixture connectors are refused). `SAMPLE_SCANS_ENABLED` (default `true`)
  independently allows only `POST /connectors/sample-scan`, which uses server-pinned synthetic fixtures and
  labels every output SYNTHETIC / DEMO DATA; set it to `false` to disable sample scans.
* `API_DOCS_MODE` is `authenticated` (admin-only `/docs` and OpenAPI) or `disabled`.
* `DATABASE_URL` points to PostgreSQL (not SQLite).

Also set:

| Setting | Recommendation |
|---|---|
| `RATE_LIMIT_BACKEND=redis` | required when there is more than one API replica |
| `TRUSTED_PROXY_COUNT` | number of reverse proxies in front of the API, so client IPs come from `X-Forwarded-For`; also set `FORWARDED_ALLOW_IPS` for uvicorn |
| `CORS_ORIGINS` | the exact frontend origins only (empty = no CORS) |
| `ALLOW_SELF_REGISTRATION=false` | for private and self-hosted deployments; create each organisation's first admin with `docker run … python -m app.cli create-tenant --organization … --email …` (password from `QSAFE_ADMIN_PASSWORD` or a prompt) |
| `SCAN_ALLOWED_LOCAL_ROOTS` | empty unless the host or application collector must read local paths on the worker |
| `NETWORK_DENIED_TARGETS` | keep the cloud metadata endpoints; add internal ranges the scanner must never touch |
| `DATA_RETENTION_DAYS` | as agreed with the customer (0 disables purging) |
| `GROQ_API_KEY` | optional; leave empty to disable AI entirely |
| `LOG_JSON=true` | structured logs; secrets are redacted before formatting |

## Secrets management

Never bake secrets into images or commit `.env`. Inject them using one of these:

* **Environment variables** from the orchestrator's secret store (Kubernetes Secrets with
  encryption at rest, AWS Secrets Manager or SSM via the ECS task definition, Azure Key Vault
  references, or GCP Secret Manager).
* **Secret files:** set `QSAFE_SECRETS_DIR=/run/secrets`. Each file is named after a setting in lower
  case (`jwt_secret_key`, `credential_encryption_key`, `groq_api_key`, `database_url`, …).
  Environment variables take precedence.

Key rotation:

* **JWT key:** rotating it signs everyone out.
* **Credential encryption key:** rotating it makes stored credential references unreadable, so
  customers must re-enter credentials. Prefer ephemeral credentials or workload identity (IAM roles,
  managed identities, GCP workload identity), so that nothing needs storing.

## Container hardening (already in `Dockerfile` and `docker-compose.yml`)

* Multi-stage build. The runtime image has no compilers. Bytecode is precompiled and the code is owned
  by root, so it is read-only for the app user.
* Runs as non-root UID 10001, with `tini` as PID 1.
* `read_only: true` root filesystem, `tmpfs /tmp`, `cap_drop: [ALL]`, `no-new-privileges`.
* `.dockerignore` excludes `.env`, keys, tests, sample outputs, docs and `scripts/`. Only
  `samples/fixtures/{aws,azure,gcp,snowflake}` are copied (sample scans).
* A health check calls `/health`. The `Server` header and stack traces are never sent to clients.
* The compose file publishes the API on `127.0.0.1` only. Expose it through your TLS proxy.

For the Kubernetes equivalent, use `securityContext: {runAsNonRoot: true, runAsUser: 10001,
readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}`, plus an
`emptyDir` at `/tmp`, a NetworkPolicy that lets workers reach only the scan targets, and a `CronJob` or
the `beat` deployment for retention.

## Release procedure

```bash
docker build -t registry.example.com/qsafe-cbom:1.0.0 .
docker run --rm --env-file prod.env registry.example.com/qsafe-cbom:1.0.0 migrate
# then roll out the api / worker / beat deployments
```

Before each release:
- run `pytest`;
- regenerate `docs/THIRD_PARTY_LICENSES.md`;
- scan the image for vulnerabilities, for example with Trivy or Grype.

## Least-privilege scanner identities

| Provider | Suggested role |
|---|---|
| Azure | `Reader` on subscriptions, plus Key Vault data-plane read: `Key Vault Reader`, plus `Key Vault Crypto User` / `Certificate User` for key and certificate metadata. Never `Secrets User`. |
| AWS | `SecurityAudit` or `ViewOnlyAccess` (KMS `Describe*`/`List*`/`GetKeyRotationStatus`, ACM `Describe*`/`List*`, ELB `Describe*`, CloudFront `List*`, IAM `ListServerCertificates`/`GetServerCertificate`) |
| GCP | `roles/cloudkms.viewer` |
| Kubernetes | ClusterRole with `list` on secrets (metadata requested only), ingresses, `certificates.cert-manager.io` and `peerauthentications.security.istio.io` |
| PostgreSQL / MySQL | login user with no table privileges (`pg_read_all_settings` on PostgreSQL) |
| Snowflake | role with `MONITOR` on the account and `USAGE` on the stages to inventory; no data access |
| Hosts | an SSH user with read access to the configured paths only; strict host-key checking |
