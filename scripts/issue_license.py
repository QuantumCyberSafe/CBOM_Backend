"""VENDOR-ONLY tool: generate the licence signing key pair and issue signed licence keys.

The private signing key must be kept in the vendor's secrets manager / HSM and must never be deployed with
the product. Only the *public* key is configured on servers (LICENSE_PUBLIC_KEY_PEM).

    python scripts/issue_license.py keygen --out ./vendor-keys            # once
    python scripts/issue_license.py issue --key ./vendor-keys/license_signing_key.pem \
        --plan annual --licensee "Example Corp" --days 365 --max-users 25 --max-scans 500 \
        [--tenant-id <uuid>] [--features provider:azure,provider:aws,...]
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from app.services.licensing import ALL_FEATURES, PLANS, PREFIX  # noqa: E402

PLAN_DEFAULTS = {
    "trial": {"days": 14, "max_users": 3, "max_scans_per_month": 10, "max_targets_per_scan": 3,
              "features": sorted(f for f in ALL_FEATURES if f not in ("ai_recommendations", "scheduled_scans"))},
    "monthly": {"days": 31, "max_users": 10, "max_scans_per_month": 200, "max_targets_per_scan": 20,
                "features": sorted(ALL_FEATURES - {"scheduled_scans"})},
    "annual": {"days": 366, "max_users": 50, "max_scans_per_month": 1000, "max_targets_per_scan": 50,
               "features": sorted(ALL_FEATURES)},
    "enterprise": {"days": 366, "max_users": None, "max_scans_per_month": None, "max_targets_per_scan": None,
                   "features": sorted(ALL_FEATURES)},
}


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign_payload(private_key: Ed25519PrivateKey, payload: dict) -> str:
    body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    sig = private_key.sign(f"{PREFIX}.{body}".encode())
    return f"{PREFIX}.{body}.{_b64(sig)}"


def build_payload(plan: str, licensee: str, *, days: int | None = None, max_users=None, max_scans=None,
                  max_targets=None, features: list[str] | None = None, tenant_id: str | None = None) -> dict:
    d = PLAN_DEFAULTS[plan]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload = {
        "license_id": f"LIC-{uuid.uuid4().hex[:12].upper()}", "plan": plan, "licensee": licensee,
        "issued_at": now.isoformat(), "expires_at": (now + timedelta(days=days or d["days"])).isoformat(),
        "features": sorted(features or d["features"]),
        "max_users": max_users if max_users is not None else d["max_users"],
        "max_scans_per_month": max_scans if max_scans is not None else d["max_scans_per_month"],
        "max_targets_per_scan": max_targets if max_targets is not None else d["max_targets_per_scan"],
    }
    if tenant_id:
        payload["tenant_id"] = tenant_id
    unknown = set(payload["features"]) - ALL_FEATURES
    if unknown:
        raise SystemExit(f"unknown features: {sorted(unknown)}")
    return payload


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    kg = sub.add_parser("keygen")
    kg.add_argument("--out", required=True)
    iss = sub.add_parser("issue")
    iss.add_argument("--key", required=True)
    iss.add_argument("--plan", choices=PLANS, required=True)
    iss.add_argument("--licensee", required=True)
    iss.add_argument("--days", type=int)
    iss.add_argument("--max-users", type=int)
    iss.add_argument("--max-scans", type=int)
    iss.add_argument("--max-targets", type=int)
    iss.add_argument("--features")
    iss.add_argument("--tenant-id")
    a = ap.parse_args()
    if a.cmd == "keygen":
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        (out / "license_signing_key.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (out / "license_public_key.pem").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        print(f"Wrote {out}/license_signing_key.pem (KEEP SECRET, vendor only) and license_public_key.pem")
        return
    key = serialization.load_pem_private_key(Path(a.key).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("signing key must be Ed25519")
    payload = build_payload(a.plan, a.licensee, days=a.days, max_users=a.max_users, max_scans=a.max_scans,
                            max_targets=a.max_targets,
                            features=[f.strip() for f in a.features.split(",")] if a.features else None,
                            tenant_id=a.tenant_id)
    print(sign_payload(key, payload))


if __name__ == "__main__":
    main()
