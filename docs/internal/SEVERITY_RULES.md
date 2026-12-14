# CONFIDENTIAL — internal severity rules and calculation

> **Internal document. Do not distribute to customers, include in reports, or ship in product images.**
> `docs/` is excluded from the Docker image by `.dockerignore`. Customers receive the high-level
> [severity methodology](../SEVERITY_METHODOLOGY.md) only. API responses and reports never contain rule
> IDs, internal rationale or AI prompts (`FindingRecord.customer_view()`, `public_attributes()`).
> Security tests enforce this.

Source of truth: `app/engine/findings/rules.py` (rules), `severity.py` (calculation), `threats.py`
(attack registry), `evidence.py` (confidence). Regenerate the table below from code whenever rules
change. Every rule has unit tests in `tests/unit/test_findings_rules.py`.

## 1. Calculation (`compute_severity`)

1. **Status gate.**
   - `unknown` or `not_assessed` → severity `unknown`.
   - `informational` → `informational`.
2. **Base.** Start from the rule's base severity, or from a per-hit base chosen from the measured
   parameters. For example, RSA < 1024 bits is high; RSA 1024–2047 is medium.
3. **Exposure.** Applies to exposure-sensitive rules only.
   - Internet: +1 level. The cap is high, unless the rule allows critical (or its base is already higher).
   - Internal: −1 level.
   - Unknown exposure: no change.
4. **Low evidence confidence:** −1 level. Confidence is high for observed evidence; medium for
   configured, provider-documented or static-analysis evidence; low for heuristic evidence. A
   collector may lower it.
5. **Non-production path** (tests, examples, fixtures, docs): −1 level.
6. **Disabled or inactive** resource: −1 level.
7. **Floor.** Adjustments never go below `low`. Informational results only come from the status gate
   or a rule's base.
8. **Potential cap.** `potential_risk` findings are capped at `high`. Only confirmed weaknesses can be
   critical.

Each step that changes the severity is recorded in `FindingRecord.severity_rationale`. That field is
internal only; customers see severity, status, evidence and confidence.

**Critical.** A rule can only reach critical if it explicitly sets `allow_critical=True`. Today the
only such rule is **QS-SSH-001** (SSH protocol 1 accepted on an internet-exposed endpoint, observed
with high confidence). A unit test pins this set.

## 2. Status assignment

| Status | Used when |
|---|---|
| `confirmed_weakness` | the weak configuration was observed or read from authoritative configuration |
| `potential_risk` | weakness inferred from static analysis, a documented default, or incomplete data |
| `informational` | inventory fact or PQ exposure, with no present-day weakness |
| `unknown` | a cryptographic element was found but could not be classified |
| `not_assessed` | the resource could not be (fully) inspected (QS-COV-001) |

## 3. Rule catalogue

| Rule | Name | Category | Threat | Base | Exposure-sensitive | May reach critical | CWE |
|---|---|---|---|---|---|---|---|
| QS-CRYPTO-001 | Weak RSA Key Size | Cryptographic Weakness | T-FACTORING | medium | yes | no | CWE-326 |
| QS-CRYPTO-002 | Weak Diffie-Hellman Group | Cryptographic Weakness | T-DLOG | medium | yes | no | CWE-326 |
| QS-CRYPTO-003 | Weak Elliptic Curve | Cryptographic Weakness | T-DLOG | medium | yes | no | CWE-326 |
| QS-CRYPTO-004 | Deprecated DSA Algorithm | Cryptographic Weakness | T-NA | medium | no | no | CWE-327 |
| QS-CRYPTO-005 | Weak or Broken Symmetric Cipher | Cryptographic Weakness | T-CIPHER-DOWNGRADE | medium | yes | no | CWE-327 |
| QS-CRYPTO-006 | ECB Cipher Mode | Cryptographic Weakness | T-ECB | medium | no | no | CWE-327 |
| QS-CRYPTO-007 | Weak Hash Algorithm | Cryptographic Weakness | T-WEAK-HASH | low | no | no | CWE-328 |
| QS-CRYPTO-008 | Legacy HMAC Construction | Cryptographic Weakness | T-NA | informational | no | no |  |
| QS-CRYPTO-009 | JWT 'none' Algorithm Referenced | Cryptographic Weakness | T-TOKEN-FORGERY | high | no | no | CWE-347 |
| QS-CRYPTO-010 | Weak Password Hashing | Cryptographic Weakness | T-PASSWORD-CRACKING | medium | no | no | CWE-916 |
| QS-CRYPTO-011 | Non-Cryptographic Random Number Generator | Cryptographic Weakness | T-PREDICTABLE-RNG | medium | no | no | CWE-338 |
| QS-CRYPTO-012 | Unclassified Cryptographic Algorithm | Assessment Coverage | T-NA | unknown | no | no |  |
| QS-CERT-001 | Expired Certificate | Certificate Management | T-CERT-EXPIRED | medium | yes | no | CWE-298 |
| QS-CERT-002 | Certificate Expiring Soon | Certificate Management | T-CERT-EXPIRED | low | no | no | CWE-298 |
| QS-CERT-003 | Weak Certificate Signature Algorithm | Certificate Management | T-COLLISION | medium | yes | no | CWE-328 |
| QS-CERT-004 | Untrusted or Self-Signed Served Certificate | Certificate Management | T-CERT-TRUST | medium | yes | no | CWE-295 |
| QS-TLS-001 | Deprecated TLS/SSL Protocol Version | Protocol Configuration | T-DOWNGRADE | medium | yes | no | CWE-327, CWE-757 |
| QS-TLS-002 | Weak TLS Cipher Suites Enabled | Protocol Configuration | T-CIPHER-DOWNGRADE | medium | yes | no | CWE-327 |
| QS-TLS-003 | Cipher Suites Without Forward Secrecy | Protocol Configuration | T-NO-PFS | low | no | no |  |
| QS-TLS-004 | TLS Certificate Verification Disabled | Protocol Configuration | T-NO-CERT-VALIDATION | high | no | no | CWE-295 |
| QS-TLS-005 | Transport Encryption Not Enforced | Data Protection | T-CLEARTEXT | medium | yes | no | CWE-319 |
| QS-SSH-001 | SSH Protocol Version 1 Enabled | Protocol Configuration | T-SSH-WEAK | high | yes | yes | CWE-327 |
| QS-SSH-002 | Weak SSH Algorithms Enabled | Protocol Configuration | T-SSH-WEAK | low | yes | no | CWE-327 |
| QS-KEY-001 | Hard-coded Cryptographic Key | Key Management | T-KEY-DISCLOSURE | high | no | no | CWE-321, CWE-798 |
| QS-KEY-002 | Unprotected Private Key File | Key Management | T-KEY-FILE-EXPOSURE | low | no | no | CWE-312, CWE-732 |
| QS-KEY-003 | Key Rotation Not Enabled | Key Management | T-ROTATION | low | no | no | CWE-324 |
| QS-KEY-004 | Key Vault Deletion Safeguards Disabled | Key Management | T-KEY-DELETION | low | no | no |  |
| QS-DATA-001 | Encryption at Rest Disabled | Data Protection | T-DATA-DISCLOSURE | high | no | no | CWE-311 |
| QS-DATA-002 | Optional Customer-Managed Key Not Configured | Data Protection | T-NA | informational | no | no |  |
| QS-PQ-001 | Quantum-Vulnerable Public-Key Cryptography | Post-Quantum Readiness | T-HNDL | informational | no | no |  |
| QS-COV-001 | Resource Not Fully Assessed | Assessment Coverage | T-NA | unknown | no | no |  |

## 4. Stable identifiers

* `asset_id = "ast-" + sha256(provider | asset_type | identity)[:20]`
* `finding_id = "CBOM-" + upper(sha256(rule_id | asset_id | hit.key)[:12])`
* `evidence_id = "EV-" + sha256(finding_id | source)[:12]`

IDs therefore stay the same across scans of an unchanged environment. A finding ID reveals nothing about
the rule, because it is a one-way hash. The regression snapshot `tests/regression/snapshots/fixture_scan.json`
pins every ID produced by the fixture scan.

## 5. AI boundary

Groq output never changes `severity`, `status`, evidence or the finding set. The response validator
drops any `severity` field, rejects finding IDs that were not in the request, and rejects text that
claims an attack happened. The prompt (`app/ai/prompts.py`, version `rec-v1`) is confidential.
