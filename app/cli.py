"""Operator CLI (available inside the product image).

    python -m app.cli create-tenant --organization "Example Org" --email admin@example.com
        password: QSAFE_ADMIN_PASSWORD environment variable, otherwise prompted (never a CLI argument)
    python -m app.cli purge-expired
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys


def _session():
    from app.core.config import get_settings
    from app.database.session import get_sessionmaker, init_engine
    init_engine(get_settings().DATABASE_URL)
    return get_sessionmaker()()


def create_tenant(organization: str, email: str, password: str, full_name: str | None = None) -> str:
    from sqlalchemy import func, select

    from app.core.security import hash_password
    from app.models.user import Tenant, User
    from app.services.audit import audit
    if len(password) < 12:
        raise SystemExit("password must be at least 12 characters")
    with _session() as db:
        email = email.strip().lower()
        if db.scalar(select(func.count()).select_from(User).where(User.email == email)):
            raise SystemExit("an account with this email already exists")
        tenant = Tenant(name=organization)
        db.add(tenant)
        db.flush()
        user = User(tenant_id=tenant.id, email=email, full_name=full_name, password_hash=hash_password(password),
                    role="admin")
        db.add(user)
        db.flush()
        audit(db, tenant_id=tenant.id, user_id=None, action="tenant.provision", target_type="tenant",
              target_id=tenant.id)
        db.commit()
        return tenant.id


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ct = sub.add_parser("create-tenant", help="create an organisation and its first administrator")
    ct.add_argument("--organization", required=True)
    ct.add_argument("--email", required=True)
    ct.add_argument("--full-name")
    sub.add_parser("purge-expired", help="apply DATA_RETENTION_DAYS once")
    a = ap.parse_args(argv)
    if a.cmd == "create-tenant":
        pw = os.environ.get("QSAFE_ADMIN_PASSWORD") or getpass.getpass("Administrator password: ")
        tid = create_tenant(a.organization, a.email, pw, a.full_name)
        print(f"created tenant {tid} with administrator {a.email.lower()}")
    elif a.cmd == "purge-expired":
        from app.core.config import get_settings
        from app.services.retention import purge_expired_scans
        with _session() as db:
            print(f"purged {purge_expired_scans(db, get_settings().data_retention_days)} scan(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
