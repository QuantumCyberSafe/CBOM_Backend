"""FastAPI application factory."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse

from app import __version__
from app.api.deps import require_role
from app.api.middleware import RateLimitMiddleware, RequestContextMiddleware
from app.api.v1.api import api_router
from app.core.config import Settings, get_settings
from app.core.exceptions import install_exception_handlers
from app.core.logging import configure_logging
from app.database.base import Base
from app.database.session import check_database, get_engine, init_engine, safe_url

log = logging.getLogger("qsafe.app")

API_PREFIX = "/api/v1"
APP_TITLE = "QuantumCyberSafe CBOM API"
DESCRIPTION = """QuantumCyberSafe (QuantumCyberSafe.com): read-only Cryptographic Bill of Materials (CBOM) scanning and
security assessment API.

All endpoints except `/health`, login/registration and the public website forms (`POST /contact/enquiries`, `POST /feedback`)\nrequire a bearer token. Data is isolated per organisation.
Scanning is strictly read-only: the platform never modifies, rotates or remediates customer resources."""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)
    init_engine(settings.DATABASE_URL)
    log.info("database configured: %s", safe_url(settings.DATABASE_URL))   # password masked
    if settings.environment == "production":
        _assert_production_ready(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if settings.environment != "production" and settings.DATABASE_URL.startswith("sqlite"):
            import app.models  # noqa: F401  - register models
            Base.metadata.create_all(get_engine())   # dev/test convenience; production uses Alembic
        yield

    public_docs = settings.api_docs_mode == "public"
    app = FastAPI(title=APP_TITLE, version=__version__, description=DESCRIPTION, lifespan=lifespan,
                  openapi_url=f"{API_PREFIX}/openapi.json" if public_docs else None,
                  docs_url="/docs" if public_docs else None, redoc_url=None)
    install_exception_handlers(app)
    app.add_middleware(RateLimitMiddleware, settings=settings)
    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                           allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                           allow_headers=["Authorization", "Content-Type"])
    app.add_middleware(RequestContextMiddleware)
    app.include_router(api_router, prefix=API_PREFIX)

    if settings.api_docs_mode == "authenticated":
        admin = Depends(require_role("admin"))

        @app.get(f"{API_PREFIX}/openapi.json", include_in_schema=False, dependencies=[admin])
        def _openapi() -> JSONResponse:
            return JSONResponse(app.openapi())

        @app.get("/docs", include_in_schema=False)
        def _docs() -> HTMLResponse:
            # the UI shell is static; fetching the spec still requires an admin token
            return get_swagger_ui_html(openapi_url=f"{API_PREFIX}/openapi.json", title=APP_TITLE)

    @app.get("/health", include_in_schema=False)
    def health(db: bool = False) -> JSONResponse:
        # liveness only by default; ?db=true adds a database round trip (readiness). Never reveals versions,
        # hosts or error text: details are available to operators via `python -m app.cli db-check`.
        if not db:
            return JSONResponse({"status": "ok"})
        try:
            check_database()
        except Exception as exc:  # noqa: BLE001
            log.warning("database readiness check failed: %s", type(exc).__name__)
            return JSONResponse({"status": "unavailable", "database": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ok", "database": "ok"})

    return app


def _assert_production_ready(s: Settings) -> None:
    problems = []
    if "change-me" in s.jwt_secret_key.get_secret_value() or len(s.jwt_secret_key.get_secret_value()) < 32:
        problems.append("JWT_SECRET_KEY must be a strong random value")
    if not s.credential_encryption_key:
        problems.append("CREDENTIAL_ENCRYPTION_KEY is required")
    if not s.license_enforcement or not s.license_public_key_pem:
        problems.append("LICENSE_ENFORCEMENT=true and LICENSE_PUBLIC_KEY_PEM are required")
    if s.enable_fixture_providers:
        problems.append("ENABLE_FIXTURE_PROVIDERS must be false")
    if s.api_docs_mode == "public":
        problems.append("API_DOCS_MODE must be 'authenticated' or 'disabled'")
    if s.DATABASE_URL.startswith("sqlite"):
        problems.append("SQLite is not supported in production")
    if problems:
        raise RuntimeError("Refusing to start in production: " + "; ".join(problems))


_app: FastAPI | None = None


def __getattr__(name: str):
    """``uvicorn app.main:app`` — the app is built lazily so importing this module has no side effects."""
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(name)
