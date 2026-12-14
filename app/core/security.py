"""Password hashing, JWT access tokens and credential-bundle encryption."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings
from app.core.exceptions import AuthenticationError, ServiceUnavailableError

# ---------------------------------------------------------------- passwords --
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r),
                            p=int(p), dklen=32)
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------- JWT --
def create_access_token(*, user_id: str, tenant_id: str, role: str) -> tuple[str, int]:
    s = get_settings()
    expires = s.access_token_minutes * 60
    now = datetime.now(timezone.utc)
    payload = {"sub": user_id, "tid": tenant_id, "role": role, "iat": now,
               "exp": now + timedelta(seconds=expires), "typ": "access"}
    token = jwt.encode(payload, s.jwt_secret_key.get_secret_value(), algorithm=s.jwt_algorithm)
    return token, expires


def decode_access_token(token: str) -> dict[str, Any]:
    s = get_settings()
    try:
        payload = jwt.decode(token, s.jwt_secret_key.get_secret_value(), algorithms=[s.jwt_algorithm],
                             options={"require": ["exp", "sub", "tid"]})
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired token") from exc
    if payload.get("typ") != "access":
        raise AuthenticationError("Invalid token type")
    return payload


# ------------------------------------------------- credential bundle crypto --
class CredentialCipher:
    """Fernet (AES-128-CBC + HMAC-SHA256) encryption for credential bundles at rest.

    Bundles are only decrypted inside the worker immediately before collection.
    """

    def __init__(self, key: str | None):
        if not key:
            raise ServiceUnavailableError(
                "Credential storage is not configured (set CREDENTIAL_ENCRYPTION_KEY)",
                code="credential_storage_unconfigured")
        try:
            self._fernet = Fernet(key.encode() if isinstance(key, str) else key)
        except (ValueError, TypeError) as exc:
            raise ServiceUnavailableError("CREDENTIAL_ENCRYPTION_KEY is not a valid Fernet key",
                                          code="credential_storage_misconfigured") from exc

    def encrypt(self, data: dict[str, Any]) -> bytes:
        return self._fernet.encrypt(json.dumps(data, separators=(",", ":")).encode())

    def decrypt(self, token: bytes) -> dict[str, Any]:
        try:
            return json.loads(self._fernet.decrypt(token).decode())
        except InvalidToken as exc:
            raise ServiceUnavailableError("Stored credentials could not be decrypted",
                                          code="credential_decryption_failed") from exc


def get_credential_cipher() -> CredentialCipher:
    s = get_settings()
    return CredentialCipher(s.credential_encryption_key.get_secret_value() if s.credential_encryption_key else None)


def generate_fernet_key() -> str:
    return Fernet.generate_key().decode()
