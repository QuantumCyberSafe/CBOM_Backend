"""Create a local development .env from .env.example with freshly generated random secrets.

    python scripts/init_env.py            # refuses to overwrite an existing .env
    python scripts/init_env.py --force
    python scripts/init_env.py --compose  # settings for docker-compose (PostgreSQL + Redis + Celery)

Uses SQLite + the in-process thread job backend so the API runs without PostgreSQL/Redis/Docker.
"""
from __future__ import annotations

import argparse
import re
import secrets
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]

OVERRIDES = {
    "ENVIRONMENT": "development",
    "DATABASE_URL": "sqlite:///./qsafe-dev.db",
    "JOB_BACKEND": "thread",
    "JWT_SECRET_KEY": None,              # generated
    "CREDENTIAL_ENCRYPTION_KEY": None,   # generated
    "ENABLE_FIXTURE_PROVIDERS": "true",  # lets you run the offline demo providers locally
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--compose", action="store_true", help="generate values for docker-compose")
    a = ap.parse_args()
    target = ROOT / ".env"
    if target.exists() and not a.force:
        raise SystemExit(".env already exists (use --force to regenerate; existing secrets would change)")
    values = dict(OVERRIDES)
    values["JWT_SECRET_KEY"] = secrets.token_urlsafe(48)
    values["CREDENTIAL_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
    if a.compose:
        values.update({"JOB_BACKEND": "celery", "RATE_LIMIT_BACKEND": "redis",
                       "POSTGRES_PASSWORD": secrets.token_urlsafe(24), "REDIS_PASSWORD": secrets.token_urlsafe(24)})
    out = []
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Z_]+)=(.*)$", line)
        if m and m.group(1) in values:
            line = f"{m.group(1)}={values[m.group(1)]}"
        out.append(line)
    target.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"Wrote {target} (development settings, random keys). Do not commit it.")


if __name__ == "__main__":
    main()
