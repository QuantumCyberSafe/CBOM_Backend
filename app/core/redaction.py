"""Secret redaction helpers used by logging, error handling, AI sanitisation and reports."""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEY_PATTERN = re.compile(
    r"(pass(word|phrase)?|secret|token|private[_-]?key|api[_-]?key|access[_-]?key|credential|"
    r"client[_-]?secret|authorization|session[_-]?key|sas|connection[_-]?string|pkcs12|pfx)",
    re.IGNORECASE,
)

_VALUE_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]*", re.S),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{8,}"),
    re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),                       # AWS access key IDs
    re.compile(r"(?i)(aws_secret_access_key|secret_access_key)\s*[=:]\s*\S+"),
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),                          # Groq keys
    re.compile(r"(?i)(password|pwd|passwd|secret|token|apikey|api_key)\s*[=:]\s*[^\s;,&]+"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),  # JWT
    re.compile(r"(?i)(AccountKey|SharedAccessSignature|sig)=[^;&\s]+"),
    re.compile(r"(?i)://[^/\s:@]+:[^/\s@]+@"),                         # user:pass@ in URLs
]


def redact_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Remove known secret shapes and any explicitly supplied secret values from text."""
    if not text:
        return text
    out = str(text)
    for secret in extra_secrets or []:
        if secret and len(secret) >= 4:
            out = out.replace(secret, REDACTED)
    for rx in _VALUE_PATTERNS:
        out = rx.sub(REDACTED, out)
    return out


def redact_mapping(value: Any, depth: int = 0) -> Any:
    """Recursively redact values whose keys look sensitive."""
    if depth > 12:
        return REDACTED
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and SENSITIVE_KEY_PATTERN.search(k):
                out[k] = REDACTED if v not in (None, "", False) else v
            else:
                out[k] = redact_mapping(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_mapping(v, depth + 1) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def safe_error_message(exc: BaseException) -> str:
    """A credential-free description of an exception: the class name plus a redacted message.

    SDK exception text can embed request URLs, headers or connection strings, so the message is
    redacted and truncated. Callers that cannot trust even redacted text should use the class name only.
    """
    name = type(exc).__name__
    msg = redact_text(str(exc))[:300]
    return f"{name}: {msg}" if msg else name
