# Scoring engines: data mapping, formula validation and worked examples (Stage 1 + 2 draft)

**Status:** for review only. Nothing here is implemented. Approval is needed for decisions **S-1 to S-14** (§6) before any code is written.
**Formula version:** 1.0 for all three engines (`quantum-risk/1.0`, `tls-security/1.0`, `crypto-agility/1.0`).
**Supersedes:** the draft formulas in `frontend_api_contracts.md` §7.2 (quantum risk), §8.4 (TLS grade) and §11.2 (agility). Once these specs are approved, that document will be updated to point here.

## 0. What was inspected

Every input below was checked against the code. Nothing is assumed to exist just because a formula needs it.

| Source | Relevant content |
|---|---|
| `app/models/asset.py`, `app/schemas/asset.py` | `CryptoAsset` / `NormalizedAsset` fields:<br>• `algorithm`, `algorithm_family`, `key_size`, `curve`, `cryptographic_purpose`<br>• `quantum_classification`, `classical_status`, `nist_quantum_level`, `classical_security_bits`<br>• `exposure` (internet, network_reachable, internal, unknown)<br>• `evidence_status` (observed, configured, static_analysis, provider_documented, unavailable)<br>• `certificate_metadata`, `protocol` (`versions_accepted`, `versions_rejected`, `versions_not_tested`, `cipher_suites`, `key_exchange`, `policy_name`)<br>• `key_metadata` (`storage`, `key_manager`, `protection_level`)<br>• `rotation_policy`, `attributes` (`chain_trusted`, `trust_error`), `validity_end`, `collection_time` |
| `app/engine/algorithms.py` | Catalogue: `classical_status`, `quantum`, `nist_quantum_level` (0 for Shor-vulnerable, 1–5 for symmetric, hash and PQ), `classical_bits`, `parse_cipher_suite` (flags: `null_cipher`, `export`, `anonymous`, `rc4`, `des`, `3des`, `md5_mac`, `cbc`), `tls_version_status` |
| `app/scanners/network/collector.py` | Per endpoint:<br>• one handshake per protocol version (TLS 1.0–1.3) → accepted / rejected / not tested<br>• for TLS ≤ 1.2, one handshake per cipher suite the *local* OpenSSL can offer<br>• TLS 1.3: the negotiated suite only<br>• leaf certificate (whole chain on Python ≥ 3.13)<br>• one verified handshake (`create_default_context`, `check_hostname` only when the target is a hostname) → `chain_trusted`, `trust_error` (OpenSSL verify message)<br>**Not probed:** compression, renegotiation, TLS_FALLBACK_SCSV / downgrade, TLS 1.3 key-exchange group, OCSP stapling. |
| `app/engine/pq_readiness.py` | `classification_coverage_pct`, `pq_migration_readiness_pct`, discovery coverage, thresholds (70 %), `in_pq_scope` |
| `app/cbom/generator.py` | `dependencies` edges: asset → algorithm, certificate → public-key and signature algorithms, protocol → cipher-suite algorithms |
| `app/engine/findings/*` | Findings stay unchanged. Scores *read* findings; they never write or re-rate them. |
| Exposure origin per collector | **Observed from configuration:**<br>• Azure (`publicNetworkAccess` / firewall default action)<br>• AWS ELBv2 (`Scheme`)<br>**Inferred:**<br>• AWS ACM certificate "in use" → internet<br>**Hard-coded constants:**<br>• Kubernetes always `internal`<br>• Snowflake always `internet`<br>**Customer-declared:**<br>• network collector (connector setting `exposure`); otherwise `network_reachable`<br>**Probe result:**<br>• database collector `network_reachable` |
| Asset criticality / data sensitivity / retention | **Not present anywhere** (no field, no collector) |

## 1. Data mapping

Availability legend:
- **AUTO-O:** observed by a collector.
- **AUTO-D:** derived deterministically from observed or catalogue data.
- **PARTIAL:** measurable for some assets or providers only.
- **CUSTOMER:** must be supplied by the customer (new input).
- **ASSUMPTION:** configurable default, labelled as an assumption.
- **NOT MEASURABLE:** the current collectors cannot measure it.

### 1.1 Quantum-risk score

| Scoring component | Required input | Existing database field | Collector | Evidence source | Availability |
|---|---|---|---|---|---|
| A — algorithm exposure | Quantum classification of the asset's algorithm | `crypto_assets.quantum_classification` | all | algorithm catalogue (`engine/algorithms.py`) | AUTO-D |
| A — symmetric / hash margin | NIST PQ security category | `crypto_assets.nist_quantum_level` | all | catalogue | AUTO-D (null for legacy ciphers: 3DES, DES, RC4, MD5, Blowfish) |
| A — scope rule | Whether the asset is in PQ scope | computed by `engine/assessment.in_pq_scope` | – | existing function | AUTO-D (reused unchanged) |
| T — R | Required confidentiality lifetime of the data (years) | **none** | – | – | **CUSTOMER** |
| T — M | Estimated migration lead time (years) | **none** | – | – | **CUSTOMER** |
| T — H | Quantum threat horizon (years) | **none** (new setting `QUANTUM_THREAT_HORIZON_YEARS=10`) | – | configuration | **ASSUMPTION** |
| S — data sensitivity | Public / Internal / Confidential / Restricted | **none** | – | – | **CUSTOMER** |
| C — asset criticality | Low / Medium / High / Critical | **none** | – | – | **CUSTOMER** |
| E — exposure | Isolated / Internal / Partner / Public | `crypto_assets.exposure` | azure, aws (ELB), network (declared), snowflake, k8s, database | collector logic (see §0) | **PARTIAL**. Observed for Azure and AWS ELB only; network is customer-declared. `network_reachable` and `unknown` are **not** mapped (S-4). "Isolated" and "Partner" can only come from the customer. |

### 1.2 TLS security score

| Scoring component | Required input | Existing database field | Collector | Evidence source | Availability |
|---|---|---|---|---|---|
| P — protocol | Accepted protocol versions | `crypto_assets.protocol.versions_accepted` / `_rejected` / `_not_tested` | network | one handshake per version | **AUTO-O** (full enumeration of TLS 1.0–1.3). SSLv3 is "not tested" when the local OpenSSL lacks it. |
| C — cipher suites | Accepted suites | `protocol.cipher_suites` | network | TLS ≤ 1.2: enumerated against the local OpenSSL list; TLS 1.3: negotiated suite only | **AUTO-O, PARTIAL scope**. Suites the local library cannot offer (e.g. EXPORT/NULL on modern OpenSSL) are not tested. TLS 1.3 shows the negotiated suite only. |
| V — Vs trust + hostname | Chain validation and hostname check | `crypto_assets.attributes.chain_trusted`, `attributes.trust_error` (leaf certificate asset) | network | verified handshake against the scanner's system trust store | **AUTO-O**. Hostname is verified only for hostname targets, not IP targets. `null` when the verified handshake fails for non-certificate reasons, e.g. a TLS 1.0-only server and the client's TLS 1.2 minimum. |
| V — Ve expiry | Days to expiry | `crypto_assets.validity_end` / `certificate_metadata.not_after` | network | certificate | **AUTO-O** (relative to scan `started_at`, the same reference as existing rule QS-CERT-001/002) |
| V — Vg signature | Signature hash | `certificate_metadata.signature_hash_algorithm` / `signature_algorithm` | network | certificate | **AUTO-O** |
| K — key strength | Leaf public-key algorithm and size or curve | `certificate_metadata.public_key_algorithm`, `public_key_size`, `public_key_curve` | network | certificate | **AUTO-O** |
| G1 — compression disabled | TLS compression test | **none** | – | – | **NOT MEASURABLE** (Python `ssl` cannot offer compression) |
| G2 — insecure renegotiation | Renegotiation test | **none** | – | – | **NOT MEASURABLE** |
| G3 — weak/deprecated features disabled | Versions and suites | `protocol.*` | network | as P/C | AUTO-D, but **duplicates P and C** (S-7) |
| G4 — secure configuration supported | TLS 1.3, or TLS 1.2 + AEAD + forward secrecy, offered | `protocol.*` | network | as P/C | AUTO-D (overlaps P/C) |
| G5 — no downgrade / insecure behaviour | TLS_FALLBACK_SCSV and similar | **none** | – | – | **NOT MEASURABLE** |
| (scope) | Negotiated vs enumerated | `protocol.versions_not_tested`, collector limitations | network | `provider_runs.limitations` | AUTO-O (reported as `observation_scope` per component) |

### 1.3 Crypto-agility score

| Scoring component | Required input | Existing database field | Collector | Evidence source | Availability |
|---|---|---|---|---|---|
| I — inventory completeness | Classified / in-scope assets | `pq-readiness.overall.classification_coverage_pct` (in `scan_jobs.summary`) | all | existing PQ readiness (`pq-readiness/1.0`) | **AUTO-D**. Reused *as is*, so the denominator is the defensible "in-PQ-scope assets". `null` when there are 0 in-scope assets. |
| D — dependency mapping | Assets with ≥ 1 mapped dependency / assets | `cbom_records.document.dependencies` + `crypto_assets.location` | all | CBOM generator | **PARTIAL, low validity**. Only *asset → primitive* edges exist. Application → library → service topology is not discovered, so D largely restates I (S-11). |
| M — replaceability | How the algorithm is selected | `crypto_assets.evidence_status`, `asset_type`, `protocol.policy_name`, `key_metadata.storage` | application, host, cloud | static analysis, config parsers, cloud policies | **PARTIAL.** "Hard-coded" = algorithm usage in source code (static analysis). "Configurable" = config directives and named TLS policies. "Modular interface" **cannot be detected**; only the customer can attest it. |
| C — centralised configuration | Centrally managed keys and TLS policies | `key_metadata.storage`/`key_manager`, `protocol.policy_name`, QS-KEY-001/002 findings | cloud, host, application | KMS/Key Vault metadata, named policies, key files, hard-coded keys | **PARTIAL.** "Versioned" is **never observable**, so 100 needs a customer attestation. |
| Q — PQC readiness | PQ deployed, pilot, plan, evaluation | `quantum_classification = post_quantum` + `evidence_status`, `pq_migration_readiness_pct`; migration plans (new, module M5) | all | scan evidence; plan records | **AUTO-D** for observed PQ. Plan levels need M5 tables. "Evaluation underway" is **CUSTOMER** attestation only. |
| T — testing / rollout | Test automation, staged rollout, rollback | **none** | – | – | **CUSTOMER** attestation only |

### 1.4 New inputs required (proposed; not built)

**One table for customer-declared context, `asset_context`.** It holds facts the customer states, kept separate from observed facts:

- `id`, `tenant_id`
- `scope_type` ∈ {tenant_default, connector, provider, layer, asset}
- `scope_id`
- `data_sensitivity`, `criticality`, `exposure_override`
- `retention_years`, `migration_years`
- `version`, `set_by`, `set_at`, `note`, `superseded_at`

**Resolution precedence:** asset > connector > provider/layer > tenant default. Every value carries its origin, e.g. `"source": "customer:connector:pc_…"`.

**One table for customer attestations, `agility_attestation`.** Used for the agility components the scanner cannot see:

- `tenant_id`
- `component` ∈ {replaceability, centralized_configuration, pqc_readiness, testing_rollout}
- `level`
- `evidence_reference` (a document or URL)
- `attested_by`, `attested_at`, `valid_until`

Attested values are always labelled `confidence: "customer_attested"`, never `observed`.

**One results table shared by all three engines, `score_assessments`.** One table avoids three duplicate entities:

- `id`, `tenant_id`, `scan_id`
- `score_type` ∈ {quantum_risk, tls_security, crypto_agility}
- `subject_type` ∈ {asset, endpoint, scope, tenant}, `subject_id`
- `formula_version`
- `status` ∈ {scored, insufficient_data, not_rated}
- `score`, `grade_or_label`, `coverage_pct`
- `components` (JSON), `assumptions` (JSON), `inputs_snapshot` (JSON)
- `assessed_at`, `assessed_by`

Rows are **immutable**: a recalculation inserts a new row, so history and old formula versions are preserved.

## 2. Shared rules (all engines)

1. **Missing is never zero.** A component without evidence is `available: false`. It is excluded from both the numerator and the denominator, and its weight is reported as missing coverage.
2. **Score from available components:** `score = Σ(wᵢ·xᵢ) / Σ(wᵢ)` over available components (or sub-components).
3. **Coverage threshold:** `coverage = Σ(available wᵢ)`. A result is scored only if coverage ≥ 70 %. Coverage is computed in integer basis points (e.g. 0.35 + 0.25 + 0.10 = 7000 bp), so 70.0 % passes exactly and floating-point error cannot flip a boundary case.
4. **Per-component record:** every component stores:
   - `name`, `weight`, `available`, `score`
   - `evidence[]` (asset_id, scan_id, field, observed value, `collection_time` of the asset)
   - `confidence` (observed | derived | customer_declared | customer_attested | assumption)
   - `observation_scope` (TLS)
   - `unavailable_reason`
5. **Assumptions are stored separately** from observations (e.g. `H = 10 (default assumption)`).
6. **Rounding:** final scores are rounded to 2 decimals (half-up) only after all arithmetic. Grade boundaries apply to the rounded value.
7. **Determinism and independence:**
   - Same inputs + same `formula_version` → same output.
   - Groq is never called inside an engine.
   - The Copilot may *read* stored results only. A test will assert that score rows are unchanged after a Copilot call.
8. **Findings stay unchanged.** Severity and finding status are not modified. Engines read findings where noted.

---

## 3. Quantum-risk score (`quantum-risk/1.0`)

**Formula:**

`QR = (0.35·A + 0.25·T + 0.20·S + 0.10·C + 0.10·E) / Σ(available weights)`

- **Requirements:** A must be available, and coverage must be ≥ 70 %. Otherwise the result is `insufficient_data`.
- **Subject:** a single asset. A scope result (provider, connector, tenant) is an aggregate over assets (S-3).

### 3.1 Component mappings

**A — algorithm exposure.** Uses existing catalogue fields only:

| Condition | A |
|---|---|
| `quantum_classification = quantum_vulnerable` (RSA, ECC, DH, DSA, classical TLS/SSH key exchange) | 100 |
| `quantum_classification = post_quantum` (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, hybrids such as X25519MLKEM768) | 0 |
| `classical`, `nist_quantum_level = 5` (AES-256, ChaCha20-Poly1305) | 0 |
| `classical`, level 3–4 (AES-192, SHA-384/512) | 10 |
| `classical`, level 1–2 (AES-128, SHA-256, SHA3-256, HMAC-SHA-256) | 25 |
| `classical`, level null (3DES, Blowfish, MD5, RC4, DES) | 50 (S-2) |
| `unknown` / `not_assessed` | not available, so the result is `insufficient_data` |
| asset outside PQ scope (`in_pq_scope` false: KMS containers, secret metadata, libraries) | not assessed |

**T — time pressure:**

`T = 100 · clamp((R + M − H) / H, 0, 1)`

- T is available only when R, M and H are all known. H is always known through its default; R and M are customer-supplied.

**S — data sensitivity:** Public 0 · Internal 25 · Confidential 60 · Restricted/Regulated 100. Customer-supplied only.

**C — asset criticality:** Low 25 · Medium 50 · High 75 · Critical 100. Customer-supplied only.

**E — exposure:**

| Source | Mapping |
|---|---|
| Observed configuration (Azure public network access, AWS ELB scheme) | `internet` → 100; `internal` → 40 |
| Customer-declared (network connector `exposure`, or `asset_context.exposure_override`) | Public 100 / Partner 75 / Internal 40 / Isolated 10 |
| `network_reachable` (scanner reached it; public exposure not proven) | **not available** |
| `unknown` | **not available** |
| AWS ACM "in use" inference, Kubernetes constant `internal`, Snowflake constant `internet` | **not available** until S-4 is decided (these are collector defaults or inferences, not observations) |
| Observed and customer-declared values disagree | The higher-risk value is used and the conflict is flagged (S-5) |

### 3.2 Worked examples

Default H = 10 (assumption). Values computed with the exact rounding rules above.

| # | Case | A | T (R, M) | S | C | E | Coverage | QR | Status |
|---|---|---|---|---|---|---|---|---|---|
| QR-1 | RSA-2048 leaf certificate on an internet-facing AWS ALB (observed); Confidential, High; R=10, M=3 | 100 | 30 (10, 3) | 60 | 75 | 100 | 100 % | **72.00** | scored |
| QR-2 | AES-256-GCM key in Azure Key Vault, private endpoint (observed internal); Restricted, Critical; R=25, M=5 | 0 | 100 (25, 5) | 100 | 100 | 40 | 100 % | **59.00** | scored ⚠ |
| QR-3 | RSA-2048 on a public marketing site; Public, Low; R=1, M=1 | 100 | 0 (1, 1) | 0 | 25 | 100 | 100 % | **47.50** | scored |
| QR-4 | ECDSA P-256 JWT signing key found in source code; no customer context; exposure unknown | 100 | – | – | – | – | 35 % | – | **insufficient_data** (coverage) |
| QR-5 | Boundary: RSA-2048; R=7, M=3 (R+M = H → T = 0); C = Medium; S and E missing | 100 | 0 (7, 3) | – | 50 | – | **70 %** | **57.14** | scored (threshold met exactly) |
| QR-6 | Algorithm unclassifiable (`unknown`), full customer context | – | 30 | 60 | 75 | 100 | 65 % | – | **insufficient_data** (A missing) |
| QR-7 | X25519MLKEM768 hybrid KEM (post-quantum); Restricted, Critical, public; R=30, M=5 | 0 | 100 | 100 | 100 | 100 | 100 % | **65.00** | scored ⚠ |
| QR-8 | AES-128-GCM; Confidential, Medium, internal; R=10, M=3 | 25 | 30 | 60 | 50 | 40 | 100 % | **37.25** | scored |
| QR-9 | T saturates: RSA; R=20, M=5 → (25−10)/10 = 1.5 → 1; Internal, Medium; E = network_reachable (not available) | 100 | 100 | 25 | 50 | – | 90 % | **77.78** | scored |

Formulas for QR-1 and QR-5:

- **QR-1:** T = 100·clamp((10+3−10)/10) = 30. QR = (35 + 7.5 + 12 + 7.5 + 10) / 1.00 = 72.00.
- **QR-5:** QR = (0.35·100 + 0.25·0 + 0.10·50) / 0.70 = 40 / 0.70 = 57.14.

**⚠ Review finding (S-1).** In the requested additive formula, 65 % of the weight (T, S, C, E) describes *impact and context*, not quantum exposure. Two consequences:

- A fully quantum-safe asset can score up to **65** (QR-7).
- The AES-256 asset in QR-2 (**59.00**) outranks the quantum-vulnerable RSA asset in QR-3 (**47.50**).

That contradicts the purpose "exposure to future quantum threats". Two options:

- **Option A (as requested):** additive, exactly as specified.
- **Option B (gated, recommended):**

  `QR = 0.35·A + 0.65·(A/100)·K`, where `K = (0.25T + 0.20S + 0.10C + 0.10E) / 0.65`

  - Option B gives **identical results whenever A = 100**: QR-1 72.00, QR-3 47.50, QR-5 and QR-9 unchanged.
  - Context scales down with A: QR-2 and QR-7 become **0.00**; QR-8 becomes 0.35·25 + 0.65·0.25·43.85 = **15.88**.
  - Weights, components and coverage rules are unchanged.

### 3.3 Frontend explanation

The response contains per-component rows, for example:

> "Algorithm exposure 100 — RSA-2048 is vulnerable to Shor's algorithm (observed, asset ast-…)"
> "Time pressure 30 — retention 10 y + migration 3 y exceeds the 10-year horizon (assumption) by 3 y"

It also contains:

- **Coverage bar:** "Evidence coverage 70 % (threshold 70 %)"
- **Assumptions block:** H = 10 years (configurable assumption, not a prediction)
- **Missing inputs**, each with a call to action: "Set data sensitivity for this connector to improve coverage"

`insufficient_data` responses list exactly which components are missing and why.

---

## 4. TLS security score (`tls-security/1.0`)

**Formula:**

`TLS = (0.30P + 0.25C + 0.20V + 0.15K + 0.10G) / Σ(available weights)`

`V = (0.60Vs + 0.25Ve + 0.15Vg) / Σ(available V sub-weights)`

- **V's coverage contribution:** 0.20 × (available V sub-weights).
- **Grades:** A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F < 60.
- **Threshold:** coverage < 70 % → `not_rated`.
- **Subject:** one endpoint (`protocol` asset, plus its leaf certificate asset, linked by `identity_scope` `tls://host:port`).

### 4.1 Component mappings

**P — protocol.**

- Score = the **lowest accepted** version (conservative), because the collector enumerates every TLS version (S-6).
- Mapping: TLS 1.3 → 100; TLS 1.2 → 85; TLS 1.1 → 40; TLS 1.0 → 20; SSLv3 or older accepted → 0.
- If no version was accepted, P is not available.
- If SSLv3 was "not tested", P is still computed, but `observation_scope` notes "SSLv3 not testable with the scanner's TLS library".

**C — cipher suites.** Score = the **weakest accepted** suite, classified with the existing `parse_cipher_suite`:

| Suite properties | C |
|---|---|
| flags contain `null_cipher`, `export`, `anonymous`, `rc4` or `3des`; or cipher is DES | 0 |
| other non-AEAD, non-CBC legacy ciphers (e.g. SEED, IDEA, CAMELLIA-CBC with an MD5 MAC) | 20 |
| `cbc` flag with HMAC-SHA-1/SHA-256/SHA-384 (HMAC-SHA-1 remains acceptable for HMAC per SP 800-131A Rev. 2) | 60 (S-8) |
| AEAD (GCM, CCM, ChaCha20-Poly1305) | 100 |

`observation_scope` for C reads: "TLS ≤ 1.2: enumerated against N locally supported suites; TLS 1.3: negotiated suite only".

**Vs — trust and hostname.** Mapped from `chain_trusted` and `trust_error`:

| Condition | Vs |
|---|---|
| `chain_trusted = true` and the target is a hostname (hostname verified) | 100 |
| `chain_trusted = true` and the target is an IP address (hostname not applicable) | 100, with `observation_scope: "hostname not verified (IP target)"` (S-9) |
| `trust_error` contains "expired" or "Hostname mismatch" | 0 |
| `trust_error` contains "self-signed", "self signed", "unable to get local issuer" or "unable to verify" | 30 |
| any other `trust_error` | 30 |
| `chain_trusted = null` | not available |

**Ve — expiry.** Days remaining are measured from the scan's `started_at` (the same clock as the existing expiry rules):

| Days remaining | Ve |
|---|---|
| ≤ 0 (expired) | 0 |
| 0 < d ≤ 30 | 50 |
| 30 < d ≤ 90 | 75 |
| > 90 | 100 |

**Vg — signature.**

| Signature | Vg |
|---|---|
| SHA-256/384/512, SHA-3, EdDSA, ML-DSA | 100 |
| SHA-1 | 20 |
| MD5 / MD2 | 0 |
| unknown | not available |

**K — leaf public-key strength.**

| Key | K |
|---|---|
| RSA ≥ 3072 | 100 |
| RSA 2048 | 80 |
| RSA 1024–2047 | 20 |
| RSA < 1024 | 0 |
| EC ≥ 256 bits (P-256, P-384, P-521, Ed25519, Ed448) | 100 |
| EC 224 | 60 |
| EC < 224 | 20 |
| ML-DSA / SLH-DSA | 100 (S-10) |
| DSA, unknown | not available |

**G — configuration quality.**

- Formula: `G = 20 × passed checks`.
- G is available only when at least 3 of the 5 checks were actually tested (S-7).
- With the current collector, only G3 and G4 are testable (G1, G2 and G5 are always "untested"), so **G is never available**. TLS coverage is therefore capped at 90 %.

### 4.2 Worked examples

G is not available in examples TLS-1 to TLS-6 and TLS-8 (current collector).

| # | Case | P | C | Vs / Ve / Vg → V | K | Coverage | Score | Grade |
|---|---|---|---|---|---|---|---|---|
| TLS-1 | Accepts TLS 1.3 + 1.2; all AEAD; trusted, hostname OK, 200 days; SHA-256; RSA-2048 | 85 | 100 | 100/100/100 → 100 | 80 | 90 % | **91.67** | **A** |
| TLS-2 | Accepts TLS 1.0–1.2; DES-CBC3-SHA accepted; trusted; 45 days; SHA-256; RSA-2048 | 20 | 0 | 100/75/100 → 93.75 | 80 | 90 % | **40.83** | **F** |
| TLS-3 | TLS 1.3 only; self-signed (IP target); 400 days; SHA-256; P-256 | 100 | 100 | 30/100/100 → 58.00 | 100 | 90 % | **90.67** | **A** ⚠ |
| TLS-4 | TLS 1.3 only; certificate expired *and* hostname mismatch; SHA-256; RSA-3072 | 100 | 100 | 0/0/100 → 15.00 | 100 | 90 % | **81.11** | **B** ⚠ |
| TLS-5 | Handshake succeeded but no certificate could be parsed; trust unknown | 85 | 60 | – | – | 55 % | – | **not_rated** |
| TLS-6 | Boundary: only Vs known within V (Ve and Vg missing), no K | 100 | 100 | 100/–/– → 100 | – | **67 %** (30+25+12) | – | **not_rated** |
| TLS-7 | Same as TLS-1, but with a future collector that tests G (3 of 5 passed) | 85 | 100 | 100 | 80 | 100 % | **88.50** | **B** |
| TLS-8 | TLS 1.2 only; ECDHE-RSA-AES256-SHA (CBC + HMAC-SHA1); trusted; 20 days; SHA-1 signature; RSA-2048 | 85 | 60 | 100/50/20 → 75.50 | 80 | 90 % | **75.11** | **C** |

Grade boundaries: 90.00 → A, 89.99 → B, 60.00 → D, 59.99 → F.

**⚠ Review finding (S-12).** Under the specified weights:

- A self-signed endpoint still earns an **A** (TLS-3).
- An endpoint with an **expired certificate and a hostname mismatch** earns a **B** (TLS-4).
- The reason is that V carries only 20 % of the weight. Browsers refuse both connections outright.

**Recommended addition: grade caps.** The numeric score stays unchanged and the caps are listed in `grade_caps_applied`:

- expired certificate or hostname mismatch → grade **F**
- untrusted or self-signed → at most **C**
- SSLv3 or any `null`/`export`/`anonymous` suite accepted → **F**

With the caps, TLS-3 becomes **C** and TLS-4 becomes **F**.

### 4.3 Frontend explanation

- **Per component:** observed values with their scope. For example:
  > "Protocol 85 — lowest accepted version TLS 1.2 (enumerated: 1.3, 1.2 accepted; 1.1, 1.0 rejected; SSLv3 not tested)"
- **Grade badge,** with any caps and their reason.
- **Coverage:** "90 % — configuration checks (compression, renegotiation, downgrade protection) are not tested by this scanner".
- **Unchanged statement:** "TLS 1.3 key-exchange group not observable", as in the existing limitation.

---

## 5. Crypto-agility score (`crypto-agility/1.0`)

**Formula:**

`CA = (0.20I + 0.20D + 0.20M + 0.15C + 0.15Q + 0.10T) / Σ(available weights)`

- **Requirement:** coverage ≥ 70 %.
- **Labels:** Excellent ≥ 90 · Advanced ≥ 75 · Developing ≥ 60 · Limited ≥ 40 · Poor < 40.
- **Subject:** a scan scope (tenant, provider or connector).

### 5.1 Component mappings

**I — inventory completeness.**

- `I = classification_coverage_pct` from the existing PQ readiness block for the same scope (`overall`, `by_provider` or `by_layer`).
- It is not available when in-scope assets = 0.
- No new calculation is introduced.

**D — dependency mapping.**

- `D = 100 × (in-scope assets whose CBOM component has ≥ 1 `dependsOn` edge **and** a resolvable location) / in-scope assets`.
- **Low validity:** see S-11, which recommends excluding D until topology discovery exists.

**M — replaceability.** The per-asset level is chosen as follows, and M is the mean over assets with a known level:

| Evidence | Level |
|---|---|
| `evidence_status = static_analysis` with algorithm usage in code (algorithm chosen in code) | 0 |
| asset from a configuration file, cloud TLS policy (`protocol.policy_name`) or KMS key spec | 75 (configurable) |
| configuration with partially fixed parameters (e.g. a fixed curve in config, but the protocol is negotiable) | 50 |
| observed endpoint with no configuration source | unknown |
| customer attestation "modular interfaces" | 100 (attested) |

**C — centralised configuration.** Let `r = centrally managed / applicable`, where centrally managed means a key in a cloud KMS/HSM or a TLS policy set by a named managed policy. Key files, hard-coded keys and host config files count as distributed.

| Ratio r | Level |
|---|---|
| r ≥ 0.9 | 75 ("mostly centralised"; 100 requires attestation of versioning) |
| 0.5 ≤ r < 0.9 | 50 |
| 0 < r < 0.5 | 25 |
| r = 0 with applicable assets | 25 |
| no applicable assets | not available |
| customer attestation "centralised and versioned" | 100 |

**Q — PQC readiness.** The first matching condition wins:

| Condition | Q |
|---|---|
| observed (`evidence_status = observed`) post-quantum assets **and** `pq_migration_readiness_pct ≥ 90` | 100 |
| any observed or configured post-quantum asset | 75 ("PQ in limited deployment"; a scan cannot confirm whether a deployment is a pilot) |
| an approved migration plan with preflight run (M5) | 50 |
| a draft plan, or a customer attestation "evaluation underway" | 25 |
| PQ readiness `assessed` and none of the above | 0 |
| PQ readiness `insufficient_data` / `not_assessed` | not available |

A plan never yields more than 50.

**T — testing and rollout.** Customer attestation only, using the requested levels (100/75/50/25/0). Without an attestation, T is not available.

### 5.2 Worked examples

| # | Case | I | D | M | C | Q | T | Coverage | CA | Label |
|---|---|---|---|---|---|---|---|---|---|---|
| CA-1 | Fixture-like tenant, automated evidence only (classification 88 %, PQ seen on a few assets, readiness 7.5 %) | 88 | 60 | 50 | 50 | 75 | – | 90 % | **64.83** | Developing |
| CA-2 | Mature organisation, full attestations | 100 | 90 | 75 | 100ᵃ | 100 | 100ᵃ | 100 % | **93.00** | Excellent |
| CA-3 | Only I and Q known | 70 | – | – | – | 0 | – | 35 % | – | **insufficient_data** |
| CA-4 | Boundary: D excluded (S-11), T unknown; all code hard-coded | 100 | – | 0 | 25 | 50 (approved plan) | – | **70 %** | **44.64** | Limited |
| CA-5 | Approved plan, no PQ deployed (plan capped at 50) | 95 | 80 | 75 | 75 | 50 | 50ᵃ | 100 % | **73.75** | Developing |
| CA-6 | No finished scan; only a testing attestation | – | – | – | – | – | 75ᵃ | 10 % | – | **insufficient_data** |

ᵃ customer-attested

- **CA-1 calculation:** (17.6 + 12 + 10 + 7.5 + 11.25) / 0.90 = 58.35 / 0.90 = 64.83.
- **Label boundaries:** 90.00 → Excellent, 89.99 → Advanced, 40.00 → Limited, 39.99 → Poor.

### 5.3 Frontend explanation

- **Each component** shows its value, source (observed / derived / attested) and evidence count. For example:
  > "Replaceability 50 — 14 assets use algorithms fixed in source code (static analysis), 20 use configurable TLS policies"
- **Attested values** are visibly labelled as such.
- **Missing components** come with the action that would supply them, e.g. "Upload testing-process attestation".

---

## 6. Decisions requested

| # | Decision | Recommendation |
|---|---|---|
| S-1 | Quantum risk: additive (A) or gated (B) | **B.** It is identical to A for vulnerable assets and stops quantum-safe assets from scoring 59–65. |
| S-2 | A for classical algorithms without a NIST level (3DES, MD5, RC4, Blowfish) | 50. Their classical weakness is already reported by findings, so it is not double-counted as quantum risk. |
| S-3 | Aggregating asset scores to a scope (connector, provider, tenant) | Report the **maximum** (worst asset) as the headline, plus the distribution (counts per band, mean) and the number of `insufficient_data` assets |
| S-4 | Exposure that is a collector default or inference (Kubernetes `internal`, Snowflake `internet`, ACM "in use" → internet) | Treat as **not available** for E. Do not change the collectors. |
| S-5 | Observed and customer exposure disagree | Use the higher-risk value and flag the conflict |
| S-6 | P from the lowest or the highest accepted version | Lowest (conservative). The highest is shown for information. |
| S-7 | G is not measurable today (3 of 5 checks impossible with Python `ssl`) | G is not available. Do **not** add sslyze (AGPL licence, incompatible with the proprietary product). Revisit in a later phase with a purpose-built probe. |
| S-8 | CBC + HMAC-SHA-1 suites | 60 (HMAC-SHA-1 is still acceptable for HMAC under SP 800-131A Rev. 2) |
| S-9 | IP targets (hostname not verifiable) | Vs = 100 if the chain is trusted, with the scope note |
| S-10 | PQ leaf keys (ML-DSA, SLH-DSA) in K | 100 |
| S-11 | D (dependency mapping) has low validity with today's data | **Exclude D in v1.0** (weight counted as missing). Re-introduce it in a later version once topology discovery exists. |
| S-12 | TLS grade caps | Add them (expired or mismatch → F; untrusted → ≤ C; SSLv3/NULL/EXPORT/anon → F) |
| S-13 | Customer context and attestation storage | New tables `asset_context` and `agility_attestation`, with history (§1.4) |
| S-14 | When scores are computed | TLS and agility: computed on first read per (scan, formula version) and persisted. Quantum risk: computed on request, because customer context changes, and persisted each time. No change to the scan runner. |

## 7. Test plan for the engines (written with the implementation, after approval)

Every worked example above becomes a table-driven unit test. In addition:

- **Mapping tests:**
  - every row of every mapping table
  - every grade and label boundary (x.99 / x.00)
  - coverage exactly 70 % (basis points) and 69.99 %
- **Missing-evidence tests:** missing ≠ 0. The same inputs with a component removed must change coverage, not add a zero.
- **Unknown-algorithm test:** QR returns `insufficient_data`.
- **Determinism:** the same inputs, run twice, produce byte-identical results.
- **Persistence:** history rows are immutable. A v1.0 result is unchanged after a hypothetical v1.1 is registered.
- **Tenant isolation** on score and context endpoints.
- **Groq independence:** with a mocked Groq returning altered numbers, stored scores are unchanged.
- **Regression:** the M0 contract snapshots stay green, which proves findings, severities, PQ readiness and existing APIs are unchanged.
