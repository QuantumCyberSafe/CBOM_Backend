# Third-party software inventory

QuantumCyberSafe CBOM Platform uses the open-source components below. **They belong to their respective authors
and are used under their own licences; no ownership of them is claimed.** All of them are used as
unmodified, separately installed Python packages.

The versions and licence identifiers come from the installed package metadata (`importlib.metadata`)
of the pinned versions on 2026-12-10. Regenerate this list whenever the requirements change.

## Runtime (`requirements.txt`)

| Package | Version | Licence |
|---|---|---|
| fastapi | 0.166.0 | MIT |
| uvicorn | 0.56.0 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic-settings | 2.16.4 | MIT |
| email-validator | 2.4.0 | Unlicense |
| python-multipart | 0.0.34 | Apache-2.0 |
| SQLAlchemy | 2.1.10 | MIT |
| alembic | 1.20.1 | MIT |
| psycopg (binary) | 3.3.10 | **LGPL-3.0-only** |
| celery | 5.7.0 | BSD-3-Clause |
| redis (redis-py) | 8.2.0 | MIT |
| httpx | 0.29.0 | BSD-3-Clause |
| Jinja2 | 3.1.6 | BSD-3-Clause |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| cyclonedx-python-lib | 11.14.0 | Apache-2.0 |
| jsonschema | 4.26.0 | MIT |
| PyJWT | 2.15.1 | MIT |
| PyYAML | 6.0.4 | MIT |

## Provider SDKs (`requirements-providers.txt`, optional)

| Package | Version | Licence |
|---|---|---|
| boto3 | 1.44.22 | Apache-2.0 |
| azure-identity | 1.27.1 | MIT |
| azure-keyvault-keys / -certificates / -secrets | 4.12.0 | MIT |
| azure-mgmt-keyvault | 14.1.0 | MIT |
| azure-mgmt-storage | 25.3.0 | MIT |
| azure-mgmt-web | 11.0.1 | MIT |
| azure-mgmt-sql | 4.0.0 | MIT |
| azure-mgmt-network | 33.2.0 | MIT |
| azure-mgmt-resource | 26.0.0 | MIT |
| azure-mgmt-subscription | 3.1.1 | MIT |
| google-cloud-kms | 3.19.0 | Apache-2.0 |
| kubernetes | 37.0.3 | Apache-2.0 |
| snowflake-connector-python | 5.3.0 | Apache-2.0 |
| PyMySQL | 1.2.4 | MIT |
| paramiko | 5.1.0 | **LGPL-2.1** |

## Development only (not shipped in the image)

| Package | Version | Licence |
|---|---|---|
| pytest | 9.2.0 | MIT |
| pytest-cov | 7.1.0 | MIT |

## Container base images and services

| Component | Licence |
|---|---|
| `python:3.12-slim` (Debian) | PSF-2.0 (CPython); Debian packages under their own licences |
| git, ca-certificates, tini (installed in the runtime image) | GPL-2.0 (git), MPL-2.0 / public domain (CA bundle), MIT (tini) |
| PostgreSQL 16 (compose service) | PostgreSQL Licence |
| Redis 7 (compose service) | BSD-3-Clause (Redis ≤ 7.2) — check the licence of the exact image tag you deploy |

## Standards and data

* **CycloneDX 1.6** specification and JSON schema (OWASP Foundation), Apache-2.0. The schema is
  bundled in `cyclonedx-python-lib`.
* Algorithm classifications follow public guidance (NIST SP 800-131A, SP 800-57, FIPS 203/204/205,
  NIST IR 8547 draft, IETF RFCs). The classification tables are original work, not copied text.

## Compliance notes

* **LGPL components (psycopg, paramiko).** They are dynamically imported, unmodified, and installed as
  separate packages that a licensee can replace with another compatible version. Their licence texts
  ship inside the installed packages (`*.dist-info/licenses`). If we modify either library, we must
  publish the modified source under the LGPL.
* **Apache-2.0 components.** NOTICE files ship inside the installed packages and must stay in any
  redistributed image.
* **git (GPL-2.0)** runs as a separate program (subprocess) for read-only repository cloning. It is not
  linked into the application.
* Before each release, regenerate this inventory. Optionally attach an SBOM of the product image, for
  example `cyclonedx-py environment`.
