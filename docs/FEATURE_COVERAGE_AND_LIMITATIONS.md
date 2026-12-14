# Feature coverage and limitations (Phase 1)

Status key:
- ✅ implemented and tested offline;
- 🟡 implemented, but only verified against fixtures or mocks (not yet against a live service);
- ⛔ not implemented.

## Collectors

| Collector | Status | Covered | Known limitations |
|---|---|---|---|
| Azure | 🟡 | Key Vault / Managed HSM config, key metadata (type, size, curve), rotation policies, certificates (public DER), secret metadata, Storage / App Service / SQL (TLS, TDE, protector) / Application Gateway TLS policies | Verified with fixtures and SDK-shaped fakes; no live tenant test in this delivery. Other services (Cosmos DB, Front Door, API Management, …) are not covered. |
| AWS | 🟡 | KMS, ACM, ELBv2 listeners and SSL policies, CloudFront, IAM server certificates | Same as Azure. RDS, S3 bucket encryption, Secrets Manager metadata and CloudHSM are not covered. |
| GCP | 🟡 | Cloud KMS key rings and keys | Only KMS. Load-balancer SSL policies, Cloud SQL TLS and CMEK usage per resource are not covered. |
| Snowflake | 🟡 | Encryption parameters, CMK (Tri-Secret Secure) status, stages, network policy; allow-listed SQL | Built-in AES-256 encryption is *provider-documented*, not observed. |
| Network | ✅ | TLS versions, TLS ≤ 1.2 cipher enumeration, TLS 1.3 suite, leaf certificate and trust validation; SSH banner and KEXINIT lists | Python's `ssl` cannot report the negotiated TLS 1.3 key-exchange group, so TLS 1.3 PQ status is reported as *unknown*. It also cannot force TLS 1.3 suites, and before Python 3.13 it only exposes the leaf certificate. SSLv2/v3 are only testable if the local OpenSSL still supports them (otherwise "not tested"). Tested against a real local TLS server; in fixture mode hostnames are still resolved through DNS. |
| Host | 🟡 | Certificates, key-file type and permissions, PKCS#12 / JKS inventory, sshd / nginx / Apache / OpenSSL / PostgreSQL crypto settings, locally or over SFTP | No password guessing, so encrypted keystores are inventoried by type only. Windows certificate stores are not read. |
| Application | ✅ | Pattern rules for Python / JS / TS / Java / Go / C# / config files, dependency manifests, certificates in repositories, hard-coded key detection (value never stored) | Static patterns, not data-flow analysis, so findings are *potential* unless unambiguous. Fixture mode skips the limitation notes. |
| Kubernetes | 🟡 | TLS secret metadata only, Ingress TLS, cert-manager Certificates, Istio PeerAuthentication | Certificate details come from cert-manager resources only. Secrets not managed by cert-manager are inventoried without algorithm or size. |
| Databases | 🟡 | PostgreSQL (`ssl`, `ssl_min_protocol_version`, ciphers, `password_encryption`, session TLS) and MySQL (TLS variables, auth plugins) | No SQL Server, Oracle or MongoDB. |

## Engines and outputs

| Feature | Status | Notes |
|---|---|---|
| Normalised asset model and stable asset IDs | ✅ | one model for every collector |
| Central deterministic findings engine | ✅ | 31 rules, each unit-tested; stable `CBOM-` IDs pinned by a regression snapshot |
| Separate status and severity; context-aware severity | ✅ | see [SEVERITY_METHODOLOGY.md](SEVERITY_METHODOLOGY.md). Critical is reserved for one rule (SSH-1 on internet-exposed endpoints). |
| Attack / threat registry ("Not directly applicable") | ✅ | |
| Exact locations and evidence with confidence | ✅ | |
| PQ readiness (discovery, classification, readiness kept separate) | ✅ | see [PQ_READINESS.md](PQ_READINESS.md) |
| CycloneDX 1.6 CBOM, schema-validated | ✅ | `JsonStrictValidator(1.6)` on every scan; the result is stored and shown in `summary.json` |
| `cbom-report.html` (sections A–G), CSV, findings JSON, `summary.json` | ✅ | HTML checked visually at desktop and narrow widths, in dark mode |
| Groq recommendations: sanitised, validated, fallback, provenance | 🟡 | tested with a mocked Groq API (success and outage); not called live in this delivery |
| Cancellation, partial / failed provider handling | ✅ | |
| Deletion (`DELETE /scans/{id}`) and retention purge | ✅ | |

## Platform

| Feature | Status | Notes |
|---|---|---|
| REST API `/api/v1` with pagination | ✅ | 26 documented paths (32 operations) |
| JWT auth, roles, tenant isolation | ✅ | cross-tenant access returns 404 |
| Rate limiting (memory or Redis) | ✅ | Redis backend not exercised against a live Redis in tests |
| Encrypted credential references (Fernet) | ✅ | |
| Licensing (trial / monthly / annual / enterprise; features, scan and user limits) | ✅ | offline signed keys; no online validation or revocation |
| Audit log | ✅ | |
| Alembic migrations | ✅ | the upgrade and model diff are tested on SQLite, and the PostgreSQL DDL is rendered offline. The migration has not been run against a live PostgreSQL server in this delivery. |
| Celery worker, beat, Docker image, compose | 🟡 | the compose file validates (`docker compose config`). The image was **not built** here because the Docker daemon was not running. Celery is not run against a live broker in tests (the inline and thread backends are used). |
| Operator CLI (`python -m app.cli create-tenant`, `purge-expired`) | ✅ | |

## Not implemented (Phase 1)

* **Phase 2 is out of scope by design:** remediation, key rotation, certificate replacement, config
  changes, policy enforcement and any write to customer infrastructure.
* Frontend (this is the backend only; the HTML report is a standalone file).
* Scheduled or recurring scans (the licence feature flag exists, but there is no scheduler).
* SSO / SAML / OIDC, MFA, password reset, refresh tokens, user role changes after creation.
* Scan-to-scan comparison and trend views (finding IDs are stable, so this can be built on top).
* Online licence server, licence revocation.
* Multi-region or HA deployment manifests (Kubernetes / Helm). Docker Compose only.

## Data-quality rules the platform follows

* Assets, findings, evidence, locations and timestamps come only from collected data. Fixture data
  is synthetic and clearly labelled as offline/demo.
* Unknown or uninspected items are reported as *unknown* or *not assessed*, never as secure.
* PQ readiness shows "Insufficient data" or "Not assessed" when coverage is below the thresholds.
* AI cannot add findings, change severity or status, or claim an attack occurred.
