# Stage 1 — Reference Project Analysis

Two reference projects were inspected (read-only). Their `.env` files and any
credential-like values were **not opened, copied or used**. They are treated as
potentially exposed.

| Ref | Location | Nature |
|---|---|---|
| **R1** | `Downloads/cbom/ccode` | CLI scanner (`cbom_scan.py`) producing CycloneDX 1.6 + CSV + HTML + summary.json |
| **R2** | `Downloads/pqc-migration-platform` | FastAPI "PQC migration control plane" (SQLite store, connectors, explorer, proxy, crypto-ops) |

(`Downloads/cybersafe` is a React/Vite frontend and is out of scope for a backend build.)

## 1. Folder structure (relevant parts)

```
R1 cbom/ccode
  cbom_scan.py                 CLI entry; runs layers sequentially, writes 4 outputs
  cbom/algorithms.py           name normaliser + AlgoInfo (status, classical bits, NIST level, OID)
  cbom/bom.py                  CBOM builder (components, deps, flat "findings" rows)
  cbom/report.py               CSV / HTML / summary
  cbom/collectors/{network,host,application,cloud,snowflake,kubernetes,common}.py
  tests/test_cloud_integrations.py   unittest with fake Snowflake / Azure modules
  sample-output/               example outputs

R2 pqc-migration-platform
  app/main.py, app/api/routes.py (740 lines, ~60 endpoints)
  app/core/{models,algorithms,certs,inventory,store}.py
  app/connectors/{base,operational,scheduler}.py   network/PKI/cert-manager/IaC/CMDB/cloud-KMS
  app/explorer/{scanner,rules,cbom,cbomkit,cli}.py source/config/dependency scanning
  app/manager/{risk,control_plane,epss}.py         Mosca-based risk scoring, policies, waves
  app/proxy/*, app/crypto/pqc.py                   PQC tunnel + keygen (Phase-2 style, out of scope)
  app/compliance/*, app/qbom/*, app/sbom/*         regulatory mapping, QBOM, SBOM import
  tests/test_platform.py                           23 pytest tests
```

## 2. Capability matrix — implemented vs. claimed

Legend: ✅ implemented in code · ⚠️ partially / with caveats · ❌ not implemented (claimed or required only)

| Capability | R1 | R2 | Notes from code inspection |
|---|---|---|---|
| Azure subscriptions enumeration | ❌ | ❌ | R1 only scans explicitly-named Key Vaults |
| Azure Key Vault keys (RSA/EC/oct metadata) | ✅ | ⚠️ import-only | R1 `KeyClient.get_key`; RSA size from modulus length; oct size not fetched |
| Azure Managed HSM | ❌ | ❌ | not present |
| Azure key rotation policy | ✅ | ❌ | R1 `get_key_rotation_policy` |
| Azure certificates + issuer | ✅ | ❌ | R1 parses `.cer` bytes |
| Azure secret metadata | ❌ | ❌ | R1 explicitly avoids secrets entirely |
| Azure vault configuration (soft delete / purge) | ❌ | ❌ | |
| Azure Storage / App Service / SQL / App Gateway TLS | ❌ | ❌ | none implemented |
| AWS KMS (spec, rotation) | ✅ | ⚠️ | R1 paginates `list_keys`; rotation only for symmetric customer keys |
| AWS ACM | ✅ | ❌ | R1 uses `get_certificate` (public PEM) |
| AWS ELBv2 TLS policies | ✅ | ⚠️ IaC only | R1 `describe_listeners` not paginated |
| AWS CloudFront min TLS | ✅ | ❌ | |
| AWS IAM server certificates | ✅ | ❌ | |
| GCP Cloud KMS key rings / keys | ✅ | ⚠️ import | R1 – no rotation period, no pagination concerns (iterator) |
| Snowflake account context / parameters | ✅ | ❌ | `SELECT CURRENT_*`, `SHOW PARAMETERS IN ACCOUNT` |
| Snowflake CLIENT_ENCRYPTION_KEY_SIZE | ✅ | ❌ | |
| Snowflake CMK / Tri-Secret Secure | ✅ | ❌ | `SYSTEM$GET_CMK_INFO()` |
| Snowflake managed / internal-stage encryption | ⚠️ | ❌ | recorded as *documented* behaviour, not live |
| Network TLS (versions, suites, cert) | ✅ | ⚠️ | R1 enumerates suites; R2 single handshake |
| Network SSH KEXINIT | ✅ | ❌ | |
| Host files: certs, keys, keystores, configs | ✅ | ❌ | R1 parses private keys & guesses PKCS#12 passwords |
| Remote host over SFTP | ✅ | ❌ | `RejectPolicy` (known_hosts) |
| Application source rules (10+ languages) | ✅ | ✅ | regex rules |
| Dependency / crypto-library discovery | ✅ | ✅ | manifests |
| Kubernetes TLS secrets | ⚠️ | ❌ | R1 **reads `tls.key` private keys** |
| cert-manager | ✅ | ⚠️ YAML import | R1 assumes RSA-2048 default |
| Ingress TLS | ⚠️ | ❌ | records only "tls ingress" presence |
| Istio mTLS | ✅ | ❌ | PeerAuthentication mode |
| Database crypto config | ❌ | ❌ | "databases" only mentioned as an extension idea |
| Security findings w/ attack/threat/severity | ❌ | ⚠️ | R1 findings = flat status rows; R2 = risk score only |
| Evidence model | ⚠️ | ⚠️ | R1 `evidence.occurrences`; R2 free-form dict |
| AI recommendations | ❌ | ❌ | |
| Multi-tenant / auth | ❌ | ⚠️ single API key | |
| Background jobs | ❌ | ⚠️ asyncio loop | |
| CycloneDX 1.6 | ✅ | ✅ | neither validates against the schema in tests |

## 3. Useful workflows and data structures (requirements carried forward)

* Per-layer collectors feeding one CBOM builder (R1) → kept as **one normalised asset model**.
* Algorithm normalisation table (JCA/OpenSSL/IANA/SSH names) → rewritten as a
  context-aware knowledge base (`app/engine/algorithms.py`).
* Snowflake: read-only `SELECT`/`SHOW` only, CMK status requires `MONITOR SECURITY`,
  "unknown ≠ vulnerable", "documented ≠ observed" distinctions (R1) → kept.
* SSH KEXINIT banner parsing without login (R1) → reimplemented.
* Explicit coverage-limitation records (R1 `scan-coverage`) → first-class
  `DiscoveredResource` / `CollectionError` / coverage metrics.
* Library PQC-support reference table and non-production path down-weighting (R2) →
  context modifier in severity (test/sample paths).

## 4. Limitations and security risks found

| # | Issue | Ref | New-app response |
|---|---|---|---|
| L1 | K8s collector reads `tls.key` private keys | R1 | Secrets inventoried via **metadata-only** API; no secret data fetched |
| L2 | Host collector parses private keys; guesses PKCS#12 passwords (`changeit`, `password`) | R1 | Key blocks detected by PEM header only, discarded unparsed; **no password guessing** |
| L3 | TLS suite decomposition invents `ECDH-P-256` / `RSA-2048` for every suite | R1 | Key-exchange family recorded, curve/size `null` unless observed |
| L4 | `status` conflates severity, weakness and PQ status (`quantum-vulnerable` as a finding status) | R1 | Separate fields: severity, status, quantum classification |
| L5 | TLS 1.2/1.3 classified as quantum-vulnerable outright; SHA-1 always "broken" regardless of use | R2 | Purpose-aware rules (e.g. SHA-1 self-signed root → informational) |
| L6 | Legacy env var aliasing (`PBI_*` → `AZURE_*`), typo'd var `SNOSNOWFLAKE_USERWFLAKE_SCHEMA` | R1 | Not reproduced |
| L7 | Single global API key, no tenant isolation | R2 | JWT + tenant-scoped repositories |
| L8 | Phase-2 functions: PQC proxy tunnels, keygen endpoints returning private keys, ITSM ticketing | R2 | **Excluded** (read-only Phase 1) |
| L9 | Unpaginated `describe_listeners`, no retry/backoff, one failing provider can abort its loop | R1 | Paginators, retry w/ backoff, per-resource error capture |
| L10 | Generated CBOMs never schema-validated in tests | R1/R2 | Validated against the official CycloneDX 1.6 JSON schema |
| L11 | `sample-output` timestamps / findings can't be traced to a scan | R1 | Every finding → evidence record → scan + collector + timestamp |
| L12 | R2 Explorer accepts arbitrary server paths | R2 | Local path scanning restricted to `SCAN_ALLOWED_LOCAL_ROOTS` allow-list |

## 5. Capabilities the new application must reproduce

Azure (subscriptions, Key Vault, Managed HSM, keys, rotation policy, certificates,
secret metadata, vault config, Storage/App Service/SQL/App Gateway TLS), AWS (KMS,
ACM, ELBv2, CloudFront, IAM server certs), GCP (KMS key rings, keys, rotation),
Snowflake (context, parameters, client key size, documented encryption, CMK/TSS),
network TLS + SSH, host files/configs (local + SFTP), application source +
dependencies, Kubernetes (TLS-secret metadata, cert-manager, ingress TLS, Istio mTLS),
and — new — database TLS/password-hash configuration (PostgreSQL, MySQL).

Architecture is designed independently: see `ARCHITECTURE.md`.
