"""DEFAULT BANK FastAPI application entry point."""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.api.routes import (
    audit,
    auth,
    dashboard,
    events,
    export,
    identity,
    incidents,
    integrity,
    intelligence,
    phishing,
    recovery,
    risk,
    simulation,
    transaction,
    users,
)
from app.core.config import get_settings
from app.core.database import get_db, get_session_factory, init_db
from app.core.rate_limit import limiter
from app.modules.recovery.service import APP_VERSION, system_health
from app.seed import bootstrap

DESCRIPTION = (
    "DEFAULT BANK is a defensive banking cybersecurity research platform. "
    "It detects suspicious activity with explainable, deterministic rules. "
    "It never attacks back and never connects to real financial systems."
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = get_session_factory()()
    try:
        bootstrap(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="DEFAULT BANK API",
        description=DESCRIPTION,
        version=APP_VERSION,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            client = request.client.host if request.client else "unknown"
            if path.startswith("/api/v1/auth/"):
                allowed, retry = limiter.allow(f"auth:{client}", settings.auth_rate_limit_per_minute)
            else:
                allowed, retry = limiter.allow(f"api:{client}", settings.rate_limit_per_minute)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests. Try again later."},
                    headers={"Retry-After": str(retry)},
                )
        return await call_next(request)

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store"
        if settings.environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Device-ID"],
    )

    api = APIRouter(prefix="/api/v1")
    for router in (
        auth.router,
        users.router,
        events.router,
        dashboard.router,
        phishing.router,
        identity.router,
        transaction.router,
        integrity.router,
        intelligence.router,
        risk.router,
        incidents.router,
        audit.router,
        recovery.router,
        simulation.router,
        export.router,
    ):
        api.include_router(router)
    app.include_router(api)

    def _health(db: Session = Depends(get_db)) -> dict[str, Any]:
        return system_health(db)

    app.add_api_route("/health", _health, methods=["GET"], tags=["health"])
    app.add_api_route("/api/v1/health", _health, methods=["GET"], tags=["health"])
    return app


app = create_app()
