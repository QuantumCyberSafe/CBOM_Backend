# QuantumCyberSafe M1: authentication, authorisation and user management

**Status:** finished on 2026-12-14. Waiting for review (M1 touches existing behaviour); M2 has not started.
**Endpoints:** `POST /api/v1/auth/login`, `POST /api/v1/auth/register`. Both existed and are now verified and extended additively.

## 1. What already existed (verified, unchanged)

| Requirement | Implementation |
|---|---|
| Secure password hashing | scrypt (N=2^14, r=8, p=1), 16-byte random salt per hash, constant-time compare (`app/core/security.py`) |
| JWT access tokens | HS256. Claims `sub`, `tid`, `role`, `iat`, `exp`, `typ=access`; `exp`, `sub` and `tid` are required. Lifetime `ACCESS_TOKEN_MINUTES` (default 60) |
| Token validation | Bad signature, expiry, wrong type or a missing claim all give 401 with a generic message. The user must exist, be active, and belong to the token's tenant. |
| Role-based permissions | The role is read **from the database** on every request, not from the token, so demotion and deactivation take effect immediately. `viewer < analyst < admin`. |
| Tenant awareness | Registration creates a tenant and its first admin. Every query is tenant-scoped. |
| Registration validation | Pydantic: `organization` 2–200, `EmailStr`, password 12–256, `extra="forbid"`. Duplicate email (case-insensitive) gives 409. `ALLOW_SELF_REGISTRATION=false` gives 403. |
| Abuse protection | Login and register are rate-limited per client IP (`RATE_LIMIT_AUTH_PER_MINUTE`, default 10). Login timing is equalised with a dummy hash. Unknown and wrong-password logins return the same message. |

## 2. Changes

| File | Change | Compatibility |
|---|---|---|
| `app/schemas/api.py` | `TokenOut` gains an optional `user: UserOut \| None` (D-14). The class moved below `UserOut` (needed for the type reference). | Additive. Existing fields unchanged. The contract snapshot passes with the new field reported as additive. |
| `app/api/v1/auth.py` | Login and register return `user` (the same object as `GET /auth/me`). | Additive |
| `app/api/v1/auth.py` | A failed login on an **existing** account writes an audit row `auth.login_failed` with `details.reason` = `invalid_credentials` \| `inactive`. The password is never recorded. Unknown emails are not recorded, because there is no tenant to attribute them to and the row would store attacker-supplied input. | New audit rows only. Response unchanged (still 401 with the same message). |

The frontend (`src/api/auth.api.js`) already reads `res.user` after login, so it now gets the user without a second call.

## 3. Tests

New file `tests/integration/test_qcs_m1_auth.py` with **16 tests**:

| Area | Tests |
|---|---|
| Responses | Login returns token, `expires_in` and `user` (equal to `/auth/me`, with no hash or password in the body). Register returns an admin user, creates the tenant, and writes the `tenant.register` audit row. |
| Hashing | scrypt format; per-user salt (same password gives different hashes); verify accepts the right password and rejects a wrong one; unknown or garbage hash formats are rejected. |
| Tokens | Expired token gives 401; lifetime follows the setting; wrong tenant, wrong `typ` or missing `tid` gives 401; a forged `role=admin` claim on a viewer gives 403; a deactivated user's existing token stops working. |
| Tenant isolation | `GET /users` shows only the caller's tenant. |
| Registration | Disabled gives 403 and nothing is persisted. Validation errors (bad email, short org, missing org, short password, extra field) give 422 and never echo the password. Duplicate email in different case gives 409. |
| Login validation | Missing password, invalid email, or password over 256 characters gives 422. |
| Audit | Wrong password is audited without the secret; unknown email is not audited; the error message is identical in both cases; a deactivated user is audited as `inactive` and appears in `GET /audit-logs?action=auth.login_failed`. |
| Rate limiting | Registration is limited per IP (422, 422, then 429, 429 with a limit of 2). |

| Run | Passed | Failed | Skipped |
|---|---|---|---|
| After M0 | 226 | 0 | 6 |
| After M1 | **242** | 0 | 6 (5 live providers + opt-in PostgreSQL) |

**Intermittent failure seen in M0:** not reproduced. The timing-sensitive files (`test_m1_fixes`, `test_network_local_tls`, `tests/security`) ran clean 8 times in a row, and 5 full runs since have been clean. Every run now uses `-rf`, so a recurrence will name the test.

## 4. Notes and recommendations (not changed)

1. **`ALLOW_SELF_REGISTRATION` defaults to `true`.** Anyone who can reach the API can create a new organisation, isolated from the others. For a hosted deployment, set it to `false` and create organisations administratively. Recommendation: add it to the production start-up checks (`_assert_production_ready`). That changes start-up behaviour, so it needs your approval.
2. **Account enumeration.** Registration already reveals whether an email exists (409), and the audit write on failed logins adds a small timing difference for existing accounts. Both are acceptable while self-registration is on. With registration off, the 409 path disappears.
3. **No refresh token or logout (D-14).** The frontend calls `/auth/refresh` and `/auth/logout`. Today it falls back to re-login when it gets a 401, and logout only clears the browser session. A real logout cannot revoke an issued JWT until it expires; that would need a token denylist or refresh-token rotation.
4. **No password-reset or e-mail-verification flow** exists. It was not requested.
