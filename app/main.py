
"""FastAPI application factory for QuantumCyberSafe."""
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
from app.database.session import (
    check_database,
    get_engine,
    init_engine,
    safe_url,
)

log = logging.getLogger("qsafe.app")

API_PREFIX = "/api/v1"

APP_TITLE = "QuantumCyberSafe CBOM API"

DESCRIPTION = """QuantumCyberSafe (QuantumCyberSafe.com): read-only Cryptographic Bill of Materials (CBOM) scanning and
security assessment API.

All endpoints except `/health`, login/registration and the public website forms (`POST /contact/enquiries`, `POST /feedback`)\nrequire a bearer token. Data is isolated per organisation.
Scanning is strictly read-only: the platform never modifies, rotates or remediates customer resources."""


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""

    settings = settings or get_settings()

    # Logging configuration
    configure_logging(settings.log_level, settings.log_json)

    # Database initialization
    init_engine(settings.DATABASE_URL)

    log.info(
        "Database configured: %s",
        safe_url(settings.DATABASE_URL),
    )

    # Production configuration validation
    if settings.environment == "production":
        _assert_production_ready(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        # Development/test SQLite convenience only.
        # Production database schema must use Alembic migrations.
        if (
            settings.environment != "production"
            and settings.DATABASE_URL.startswith("sqlite")
        ):
            import app.models  # noqa: F401

            Base.metadata.create_all(get_engine())

        yield

    # API documentation configuration
    public_docs = settings.api_docs_mode == "public"

    app = FastAPI(
        title=APP_TITLE,
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
        openapi_url=(
            f"{API_PREFIX}/openapi.json"
            if public_docs
            else None
        ),
        docs_url="/docs" if public_docs else None,
        redoc_url=None,
    )

    # Exception handling
    install_exception_handlers(app)

    # Middleware
    app.add_middleware(
        RateLimitMiddleware,
        settings=settings,
    )

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=False,
            allow_methods=[
                "GET",
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
            ],
            allow_headers=[
                "Authorization",
                "Content-Type",
            ],
        )

    app.add_middleware(RequestContextMiddleware)

    # Register the existing API router.
    app.include_router(
        api_router,
        prefix=API_PREFIX,
    )

    # Authenticated API documentation
    if settings.api_docs_mode == "authenticated":
        admin = Depends(require_role("admin"))

        @app.get(
            f"{API_PREFIX}/openapi.json",
            include_in_schema=False,
            dependencies=[admin],
        )
        def _openapi() -> JSONResponse:
            return JSONResponse(app.openapi())

        @app.get(
            "/docs",
            include_in_schema=False,
        )
        def _docs() -> HTMLResponse:
            return get_swagger_ui_html(
                openapi_url=f"{API_PREFIX}/openapi.json",
                title=APP_TITLE,
            )

    # Root endpoint retained from the second main.py
    @app.get("/", include_in_schema=False)
    async def root() -> dict:
        return {
            "success": True,
            "message": "QuantumCyberSafe API is running",
            "version": __version__,
        }

    # Health endpoint
    @app.get("/health", include_in_schema=False)
    def health(db: bool = False) -> JSONResponse:
        # Liveness check
        if not db:
            return JSONResponse({
                "status": "ok",
            })

        # Database readiness check
        try:
            check_database()

        except Exception as exc:  # noqa: BLE001
            log.warning(
                "Database readiness check failed: %s",
                type(exc).__name__,
            )

            return JSONResponse(
                {
                    "status": "unavailable",
                    "database": "unavailable",
                },
                status_code=503,
            )

        return JSONResponse({
            "status": "ok",
            "database": "ok",
        })

    return app


def _assert_production_ready(s: Settings) -> None:
    """Validate mandatory production settings."""

    problems = []

    jwt_secret = s.jwt_secret_key.get_secret_value()

    if "change-me" in jwt_secret or len(jwt_secret) < 32:
        problems.append(
            "JWT_SECRET_KEY must be a strong random value"
        )

    if not s.credential_encryption_key:
        problems.append(
            "CREDENTIAL_ENCRYPTION_KEY is required"
        )

    if not s.license_enforcement or not s.license_public_key_pem:
        problems.append(
            "LICENSE_ENFORCEMENT=true and "
            "LICENSE_PUBLIC_KEY_PEM are required"
        )

    if s.enable_fixture_providers:
        problems.append(
            "ENABLE_FIXTURE_PROVIDERS must be false"
        )

    if s.api_docs_mode == "public":
        problems.append(
            "API_DOCS_MODE must be 'authenticated' or 'disabled'"
        )

    if s.DATABASE_URL.startswith("sqlite"):
        problems.append(
            "SQLite is not supported in production"
        )

    if problems:
        raise RuntimeError(
            "Refusing to start in production: "
            + "; ".join(problems)
        )


# Lazy application creation for:
# uvicorn app.main:app
_app: FastAPI | None = None


def __getattr__(name: str):
    """Build the application lazily when Uvicorn requests app."""

    global _app

    if name == "app":
        if _app is None:
            _app = create_app()

        return _app

    raise AttributeError(name)
