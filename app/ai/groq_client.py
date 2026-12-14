"""Minimal Groq (OpenAI-compatible) chat-completions client with timeout, retries and rate-limit handling.

The API key is read from settings (environment) and is never logged or returned. Prompts and responses are not
logged; only status codes, attempt counts and latencies are.
"""
from __future__ import annotations

import json
import logging
import random
import time
from collections.abc import Callable
from typing import Any

import httpx

from app.core.config import Settings

log = logging.getLogger("qsafe.ai")


class AIUnavailable(Exception):
    """AI disabled, unreachable, rate limited beyond retries, or returned an unusable response."""


class GroqClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None,
                 sleep: Callable[[float], None] = time.sleep):
        if not settings.ai_enabled:
            raise AIUnavailable("AI is not configured")
        self.settings = settings
        self.model = settings.groq_model
        self._sleep = sleep
        self._client = httpx.Client(base_url=settings.groq_base_url.rstrip("/"), timeout=settings.groq_timeout_seconds,
                                    transport=transport, follow_redirects=False,
                                    headers={"Authorization": f"Bearer {settings.groq_api_key.get_secret_value()}",
                                             "Content-Type": "application/json"})

    def close(self) -> None:
        self._client.close()

    def chat_json(self, system: str, user: str, max_tokens: int = 4096) -> dict[str, Any]:
        body = {"model": self.model, "temperature": 0.2, "max_tokens": max_tokens,
                "response_format": {"type": "json_object"},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        attempts = max(1, self.settings.groq_max_retries + 1)
        last = "unknown"
        for attempt in range(1, attempts + 1):
            t0 = time.monotonic()
            try:
                resp = self._client.post("/chat/completions", json=body)
            except httpx.TimeoutException:
                last = "timeout"
            except httpx.HTTPError:
                last = "network_error"
            else:
                log.info("groq response", extra={"status_code": resp.status_code, "attempt": attempt,
                                                 "latency_ms": int((time.monotonic() - t0) * 1000)})
                if resp.status_code == 200:
                    try:
                        content = resp.json()["choices"][0]["message"]["content"]
                        return json.loads(content)
                    except (KeyError, IndexError, ValueError, TypeError):
                        raise AIUnavailable("AI returned a malformed response") from None
                if resp.status_code == 429:
                    last = "rate_limited"
                    if attempt < attempts:
                        self._sleep(self._retry_after(resp, attempt))
                        continue
                elif resp.status_code >= 500:
                    last = f"server_error_{resp.status_code}"
                else:
                    # 4xx other than 429 are not retryable (bad key, bad request, model not found)
                    raise AIUnavailable(f"AI request rejected (HTTP {resp.status_code})")
            if attempt < attempts:
                self._sleep(min(20.0, 0.5 * 2 ** (attempt - 1)) * (0.5 + random.random() / 2))
        raise AIUnavailable(f"AI unavailable after {attempts} attempt(s): {last}")

    @staticmethod
    def _retry_after(resp: httpx.Response, attempt: int) -> float:
        ra = resp.headers.get("retry-after")
        try:
            return max(0.0, min(60.0, float(ra))) if ra is not None else min(30.0, 2.0 * attempt)
        except ValueError:
            return min(30.0, 2.0 * attempt)
