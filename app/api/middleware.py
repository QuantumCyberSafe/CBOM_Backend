"""Request id, security headers and rate limiting middleware (pure ASGI-friendly Starlette middleware)."""
from __future__ import annotations

import threading
import time
import uuid
from collections import defaultdict

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.config import Settings
from app.core.logging import request_id_var

AUTH_PATHS = ("/api/v1/auth/login", "/api/v1/auth/register")
PUBLIC_FORM_PATHS = ("/api/v1/contact/enquiries", "/api/v1/feedback")


def client_ip(request: Request, settings: Settings) -> str:
    if settings.trusted_proxy_count > 0:
        xff = [x.strip() for x in request.headers.get("x-forwarded-for", "").split(",") if x.strip()]
        if len(xff) >= settings.trusted_proxy_count:
            return xff[-settings.trusted_proxy_count]
    return request.client.host if request.client else "unknown"


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        rid = uuid.uuid4().hex
        token = request_id_var.set(rid)
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = rid
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Cache-Control", "no-store")
        h.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        if request.url.path.endswith("/reports/html"):
            # standalone report: inline script/style only, no external fetches
            h["Content-Security-Policy"] = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                                            "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        elif request.url.path == "/docs":
            # Swagger UI (only served when API_DOCS_MODE allows it) loads its assets from jsDelivr
            h["Content-Security-Policy"] = ("default-src 'none'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                                            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                                            "img-src 'self' data: https://fastapi.tiangolo.com; connect-src 'self'; "
                                            "frame-ancestors 'none'")
        else:
            h.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if request.url.scheme == "https":
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        # never disclose server implementation
        if "server" in h:
            del h["server"]
        return response


class _MemoryWindow:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.counts: dict[tuple[str, int], int] = defaultdict(int)

    def hit(self, key: str, window: int) -> int:
        with self.lock:
            if len(self.counts) > 100_000:
                cutoff = window - 2
                for k in [k for k in self.counts if k[1] < cutoff]:
                    del self.counts[k]
            self.counts[(key, window)] += 1
            return self.counts[(key, window)]


class _RedisWindow:
    def __init__(self, url: str) -> None:
        import redis
        self.r = redis.Redis.from_url(url)

    def hit(self, key: str, window: int) -> int:
        k = f"qsafe:rl:{key}:{window}"
        pipe = self.r.pipeline()
        pipe.incr(k)
        pipe.expire(k, 120)
        return int(pipe.execute()[0])


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Fixed one-minute windows per authenticated user (token subject) or per client IP.

    Login/registration have a separate, stricter per-IP budget (credential-stuffing protection).
    """

    def __init__(self, app, settings: Settings):
        super().__init__(app)
        self.s = settings
        self.store = _RedisWindow(settings.redis_url) if settings.rate_limit_backend == "redis" else _MemoryWindow()

    def _client_ip(self, request: Request) -> str:
        return client_ip(request, self.s)

    def _subject(self, request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return None
        try:
            from app.core.security import decode_access_token
            return decode_access_token(auth[7:].strip()).get("sub")
        except Exception:  # noqa: BLE001
            return None

    async def dispatch(self, request: Request, call_next) -> Response:
        if not self.s.rate_limit_enabled or not request.url.path.startswith("/api/"):
            return await call_next(request)
        window = int(time.time() // 60)
        ip = self._client_ip(request)
        if request.url.path in AUTH_PATHS:
            key, limit = f"auth:{ip}", self.s.rate_limit_auth_per_minute
        elif request.url.path in PUBLIC_FORM_PATHS and request.method == "POST":
            key, limit = f"form:{ip}", self.s.rate_limit_public_forms_per_minute
        else:
            sub = self._subject(request)
            key, limit = (f"user:{sub}" if sub else f"ip:{ip}"), self.s.rate_limit_per_minute
        try:
            count = self.store.hit(key, window)
        except Exception:  # noqa: BLE001 - limiter backend outage must not take the API down
            return await call_next(request)
        if count > limit:
            retry = 60 - int(time.time() % 60)
            return JSONResponse({"error": {"code": "rate_limited", "message": "Too many requests.",
                                           "details": {}, "request_id": request_id_var.get()}},
                                status_code=429, headers={"Retry-After": str(retry)})
        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(max(0, limit - count))
        return response
