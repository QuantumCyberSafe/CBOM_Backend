"""Crypto helpers for the payments service (fixture code)."""
import hashlib
import random
import ssl

import jwt
import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def legacy_checksum(data: bytes) -> str:
    # kept for compatibility with the 2015 partner feed
    return hashlib.md5(data).hexdigest()


def document_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt_record(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, None)


def encrypt_blob_gcm(key: bytes, iv: bytes):
    return Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()


def encrypt_legacy_blob(key: bytes):
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor()


def make_reset_token() -> str:
    reset_token = str(random.random())[2:]
    return reset_token


def issue_debug_token(claims: dict) -> str:
    return jwt.encode(claims, None, algorithm="none")


def issue_service_token(claims: dict, key: str) -> str:
    return jwt.encode(claims, key, algorithm="HS256")


def legacy_tls_context() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def fetch_partner_rates(url: str) -> dict:
    return requests.get(url, timeout=10, verify=False).json()
