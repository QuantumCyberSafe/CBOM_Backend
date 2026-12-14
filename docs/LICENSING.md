# Licensing and entitlements

The platform checks a **signed licence key** at runtime (`app/services/licensing.py`).

## Key format

```
QSAFE1.<base64url(JSON payload)>.<base64url(Ed25519 signature)>
```

| Payload field | Meaning |
|---|---|
| `license_id`, `licensee`, `plan` | identity; `plan` is `trial`, `monthly`, `annual` or `enterprise` |
| `issued_at`, `expires_at` | validity window (UTC) |
| `max_users` | active users per tenant (`null` = unlimited) |
| `max_scans_per_month` | scans per tenant per calendar month (`null` = unlimited) |
| `max_targets_per_scan` | enabled provider entries per scan |
| `features` | entitlements: `provider:<name>`, `ai_recommendations`, `html_reports`, `cbom_export`, `api_access`, `scheduled_scans` |
| `tenant_id` (optional) | binds the key to one tenant |

The backend holds **only the vendor's public key** (`LICENSE_PUBLIC_KEY_PEM`). The private signing key
stays with the vendor and is never deployed. The signature is re-verified on every entitlement check,
so editing the stored licence row in the database has no effect.

## Plan defaults (from `scripts/issue_license.py`)

| Plan | Days | Users | Scans / month | Targets / scan | Features |
|---|---|---|---|---|---|
| trial | 14 | 3 | 10 | 3 | all except AI recommendations and scheduled scans |
| monthly | 31 | 10 | 200 | 20 | all except scheduled scans |
| annual | 366 | 50 | 1000 | 50 | all |
| enterprise | 366 | unlimited | unlimited | unlimited | all |

Any of these can be overridden per key.

## Enforcement

| Check | Where | Result |
|---|---|---|
| No active licence, expired, or signature no longer valid | creating scans, users, gated features | `402 license_required` |
| Provider not licensed | `POST /scans` | `403`, with the list of unlicensed providers |
| Monthly scan or user limit reached | `POST /scans`, `POST /users` | `402` |
| Feature not licensed | HTML report, CBOM export, AI generation | `403` |
| Invalid, tampered or foreign key | `POST /license/activate` | `422 "Invalid licence key."` (no detail) |

If `LICENSE_ENFORCEMENT=false`, an unrestricted **development** entitlement applies. Production start-up
refuses to run unless enforcement is on and a public key is configured.

## Vendor operations (never on customer systems)

```bash
python scripts/issue_license.py keygen --out vendor-license-signing.pem   # once; keep in an HSM or secret store
python scripts/issue_license.py issue --key vendor-license-signing.pem --plan annual --licensee "Example Org"
```

Customers activate a key with `POST /api/v1/license/activate` (admin role). `GET /api/v1/license` shows
the status, plan, limits, usage and expiry.

`scripts/` is excluded from the product image. Do not ship `issue_license.py` or any signing key to
customers or self-hosted deployments.

## Not implemented in Phase 1

* No online subscription validation against a vendor licence server. Keys are validated offline by
  signature and expiry, so renewal means issuing a new key.
* No revocation list. To revoke, use short key lifetimes (monthly) and don't renew.
* The `scheduled_scans` entitlement exists, but there is no scan scheduler yet.
* The `api_access` entitlement is defined but not enforced separately. The REST API is the product
  interface, so every licensed tenant uses it.
* `issued_at` is informational. A key is valid from the moment it is activated until `expires_at`.
