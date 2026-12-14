# Post-quantum readiness — method and formulas

Formula version: `pq-readiness/1.0`, in `app/engine/pq_readiness.py`. Every figure is computed from the
scan's own normalised assets and resource records. Nothing is estimated or extrapolated.

## 1. Inputs

**Discovered resources.** Each resource a collector enumerates is recorded with one status:
`inspected`, `partial`, `inaccessible`, `unsupported` or `skipped`.

**Cryptographic assets.** Each asset has a quantum classification:

| Classification | Meaning |
|---|---|
| `post_quantum` | NIST PQC algorithms (ML-KEM, ML-DSA, SLH-DSA, …), or hybrid groups whose every component is PQ-safe |
| `classical` | not broken by Shor's algorithm (AES-256, SHA-2/3, HMAC, …). Grover only halves symmetric strength. |
| `quantum_vulnerable` | RSA, DSA, DH, ECDH, ECDSA, EdDSA, …; also TLS ≤ 1.2, which has no standardised PQ key exchange |
| `unknown` | the algorithm was seen but cannot be classified, e.g. TLS 1.3 when the negotiated group could not be observed |
| `not_assessed` | not enough data was collected to classify the asset |

**Out of PQ scope.** These assets are inventoried but excluded from PQ figures, because PQ readiness
does not apply to them:
- key-management containers (vaults, key rings, keystores);
- secret metadata;
- libraries;
- usages that are not cryptographic primitives, such as a non-cryptographic random-number generator or
  disabled certificate verification. These are reported as findings instead.

## 2. Formulas

Let *I*, *P*, *X* be the number of inspected, partial and inaccessible resources. Let *S* be the
in-scope assets, split into *Q* post-quantum, *C* classical, *V* quantum-vulnerable, *U* unknown and
*N* not assessed.

| Metric | Formula | Purpose |
|---|---|---|
| Discovery coverage | (I + P) / (I + P + X) | how much of what was found could be read |
| Classification coverage | (Q + C + V) / S | how many in-scope assets have a definite classification |
| Assessment coverage | (S − N) / S | how many in-scope assets were assessed at all |
| **PQ migration readiness** | Q / (Q + V) | share of public-key usages already on PQ (or PQ-hybrid) algorithms |
| Quantum-resistant share | (Q + C) / (Q + C + V) | share of classified assets that Shor's algorithm does not affect |

Unsupported and skipped resources are listed separately. They are not part of the discovery-coverage
denominator because they were never in the collector's capability scope, and they appear in report
section G.

## 3. When readiness is shown

| Condition | Overall status |
|---|---|
| No in-scope assets | `not_assessed` — "Not assessed" |
| Discovery coverage < 70 % **or** classification coverage < 70 % | `insufficient_data` — "Insufficient data", with reasons |
| Otherwise | `assessed` — figures shown |

Set the thresholds with `PQ_MIN_DISCOVERY_COVERAGE_PCT` and `PQ_MIN_CLASSIFICATION_COVERAGE_PCT`. The
same rule applies per layer and per provider. For example, in the sample scan Kubernetes shows
"Insufficient data" because its classification coverage is 44.4 %.

## 4. How to read the figures

* **A low readiness percentage is expected today.** Almost all deployed public-key cryptography is
  classical. The figure measures migration progress, not whether systems are currently broken.
* **"Quantum-vulnerable" is not a present-day vulnerability.** It means "exposed to a future
  cryptographically relevant quantum computer". Findings stay `informational` (rule `QS-PQ-001`) unless
  another weakness also applies. Harvest-now-decrypt-later risk is described, not scored as critical.
* **Readiness never treats missing data as safe.** Inaccessible resources lower discovery coverage.
  Unknown or not-assessed assets lower classification coverage instead of being counted as ready.

## 5. Sample (offline demo scan, `samples/output/summary.json`)

| Metric | Value |
|---|---|
| Discovery coverage | 97.7 % |
| Classification coverage | 87.8 % |
| Assessment coverage | 89.1 % |
| PQ migration readiness | 7.5 % (7 PQ vs 86 quantum-vulnerable) |
| Quantum-resistant share | 37.2 % |
| Overall | Assessed |
