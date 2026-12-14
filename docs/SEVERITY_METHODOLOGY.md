# How findings, status and severity are determined

*Customer-facing summary. The detailed detection rules and calculation parameters are confidential.*

## Findings come only from evidence

Every finding is produced by one deterministic findings engine, from assets the collectors actually
observed. Nothing is invented. Each finding records:

* **where**: the exact location, such as account, region, resource, file and line, host and port, or
  cluster and namespace;
* **what was observed versus what was expected**, together with the evidence source and the time it
  was collected;
* **how certain we are**: confidence is `high` when the value was read live from the target, `medium`
  when it came from configuration, static analysis or documented provider defaults, and `low` when it
  was inferred.

Finding IDs (`CBOM-…`) are stable. The same issue on the same asset keeps the same ID in every scan,
so you can track it over time.

## Status is separate from severity

| Status | Meaning |
|---|---|
| Confirmed weakness | the weak configuration was directly observed |
| Potential risk | likely weak, but not fully confirmed (for example, a code reference or a documented default) |
| Informational | inventory fact or post-quantum exposure; not a present-day weakness |
| Unknown | cryptography was found but could not be classified |
| Not assessed | the resource could not be fully inspected; we never treat this as "secure" |

## Severity levels

`critical` · `high` · `medium` · `low` · `informational` · `unknown`

Severity starts from the inherent risk of the weakness and is adjusted for context:

* **Exposure:** internet-facing raises severity for exposure-dependent issues; internal-only lowers it.
* **Evidence confidence:** weaker evidence lowers it.
* **Environment:** test or example code and disabled resources lower it.

Some limits always apply:

* Potential risks never exceed `high`.
* `critical` is reserved for confirmed, directly exploitable weaknesses on exposed systems.
* Unknown and not-assessed items have `unknown` severity. They are never rated as safe.
* Post-quantum exposure alone (for example, RSA-2048 today) is `informational`. Migration progress is
  reported in the [post-quantum readiness](PQ_READINESS.md) section, not inflated into findings.

## Attacks and threats

Each finding names the relevant attack or threat scenario, such as downgrade, certificate
impersonation or harvest-now-decrypt-later, with public references (CWE, NIST, RFC). When no specific
attack applies, the report says **"Not directly applicable"** rather than inventing one.

## AI recommendations

Optional AI recommendations explain findings and suggest remediation steps. They cannot create
findings, change severity or status, or claim that an attack occurred. Each recommendation is
labelled with its source. The platform never applies any fix automatically.
