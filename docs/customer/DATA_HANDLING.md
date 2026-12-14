# Data handling, AI processing and security practices

*Customer transparency statement for QuantumCyberSafe CBOM Platform (Phase 1).*

## 1. What we collect

The platform **only reads** cryptographic metadata. It never changes your environment.

| Source | What is read | What is never read |
|---|---|---|
| Azure | Key Vault / Managed HSM configuration; key type, size and curve; rotation policies; certificate public data; secret *names and dates*; Storage, App Service, SQL and Application Gateway TLS and encryption settings | secret values, private keys, key export, any write or crypto operation |
| AWS | KMS key metadata and rotation status; ACM certificate details; ELB listeners and TLS policies; CloudFront TLS settings; IAM server certificate public bodies | key material, private keys, secrets, any write |
| GCP | Cloud KMS key rings and keys (algorithm, purpose, protection level, rotation) | key material |
| Snowflake | account encryption parameters, customer-managed key status, stage inventory, using SELECT/SHOW only | table data |
| Network | TLS versions, cipher suites, presented certificate, SSH banner and algorithm lists | no login; no data beyond the handshake |
| Host | certificate files, key-file *type and permissions*, keystore type, crypto settings in configuration files (inside allowed directories only) | private key contents, keystore passwords (no guessing) |
| Application | source patterns, dependency manifests and config files that reference cryptography (shallow, read-only clone, deleted after the scan) | the repository is not kept after the scan |
| Kubernetes | TLS secret *metadata* (the API server returns no secret data), Ingress TLS, cert-manager Certificates, Istio mTLS policies | `tls.key` or any secret data |
| PostgreSQL / MySQL | server TLS and password-hashing settings, using allow-listed read-only statements | table data |

We recommend read-only, least-privilege identities (for example Azure Reader, AWS SecurityAudit,
`roles/cloudkms.viewer`, a Kubernetes role that can only list metadata, and a database user with no
data grants).

## 2. Credentials

* We prefer ephemeral credentials. If you ask us to store them, they are encrypted with Fernet
  (AES-128-CBC + HMAC-SHA256) using a key held only by the backend. They are never returned by the API
  (only masked identifiers), and never written to logs, reports, error messages or validation responses.
* Collection error messages are scrubbed of credential values and of known secret formats before they
  are stored.
* **Cloud credentials are never sent to the AI provider.**
* User passwords are stored as scrypt hashes. API access uses short-lived signed tokens.

## 3. Storage and isolation

* Scan results are stored in the platform database, isolated by tenant. Every query is filtered by your
  tenant, and requests for another tenant's objects return "not found".
* Results include the asset inventory, findings, evidence (observed values, never secrets), the CBOM,
  reports, recommendations, collection errors and an audit log of security-relevant actions (sign-in,
  configuration changes, scans, deletion, licence activation).

## 4. Retention and deletion

* **Retention:** finished scans and all their derived data are deleted automatically after
  `DATA_RETENTION_DAYS` (365 by default, configurable per deployment). Audit entries recording the
  deletion are kept.
* **On-demand deletion:** an administrator can permanently delete a scan with
  `DELETE /api/v1/scans/{scan_id}`. This removes its assets, findings, evidence, recommendations,
  CBOM, reports, resources, errors and history.
* Deleting a configuration also deletes its stored credential references.
* Cloned repositories and temporary files are deleted when each scan ends.
* **Ownership:** you own your scan data. If you end the service, we can export it on request and delete
  it permanently.

## 5. Third-party AI processing (Groq)

AI recommendations are **optional**. Scans, findings, severities, the CBOM and the reports do not depend
on them. When recommendations are enabled, the backend sends Groq a minimised, sanitised description of
each finding:

* **Sent:** finding name, category, attack name and threat scenario; severity and status; layer and
  provider type (for example "aws"); the description, impact and baseline recommendation; CWE; the
  asset type, algorithm, key size and purpose; evidence confidence; and allow-listed observed values
  such as protocol versions or rotation settings.
* **Never sent:** passwords, access tokens, private keys, secret values, cloud credentials, personal
  data, account/subscription/project IDs, hostnames, IP addresses, ARNs/resource IDs, file paths or
  repository URLs. IPs, hostnames, ARNs, paths and token-like strings are removed even from free text.
* AI output is validated. It cannot add findings, change severity or status, or claim an attack
  happened. Each recommendation is labelled with its source (`groq` or `fallback`), the model and the
  prompt version.
* Groq processes data under its own terms. The AI feature can be disabled for your tenant (it is a
  licensed feature) or for the whole deployment (leave `GROQ_API_KEY` empty). Deterministic built-in
  recommendations are then used.

## 6. Security practices

* Authentication on every endpoint, with role-based access (admin, analyst, viewer).
* Per-user and per-IP rate limiting, with a stricter budget for sign-in.
* Security headers (CSP, HSTS behind TLS, no-sniff, frame denial) and request IDs.
* Customers never see stack traces, internal paths or debug data.
* Collectors call only read operations. A static test checks that no collector calls a mutating API.
  Database and Snowflake statements must pass a read-only allow-list.
* The container runs as a non-root user on a read-only filesystem with all Linux capabilities dropped.
* Our detection rules, severity logic and AI prompts are confidential. Reports show results and
  evidence, never rule internals.

## 7. Open-source software

The platform is built with open-source components, which keep their own licences. See
[THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md).
