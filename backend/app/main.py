"""DEFAULT BANK FastAPI application entry point."""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.api.routes import (
    audit,
    auth,
    dashboard,
    events,
    export,
    identity,
    incidents,
    inspector,
    integrity,
    intelligence,
    org,
    organizations,
    phishing,
    portal_apps,
    recovery,
    risk,
    security_admin,
    simulation,
    transaction,
    users,
)
from app.core.config import get_settings, security_configuration_errors
from app.core.database import get_db, get_session_factory, init_db
from app.core.rate_limit import limiter
from app.modules.recovery.service import APP_VERSION, system_health
from app.seed import bootstrap
from app.services.org_app_bundles import portal_app_csp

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
    config_errors = security_configuration_errors(settings)
    if config_errors:
        raise RuntimeError("Insecure production configuration: " + " ".join(config_errors))
    is_production = settings.environment == "production"
    app = FastAPI(
        title="DEFAULT BANK API",
        description=DESCRIPTION,
        version=APP_VERSION,
        # Hide the schema and docs in production to reduce reconnaissance surface.
        docs_url=None if is_production else "/api/docs",
        redoc_url=None,
        openapi_url=None if is_production else "/api/openapi.json",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            if request.method in ("TRACE", "TRACK"):
                return JSONResponse(
                    status_code=405,
                    content={"detail": "Method not allowed."},
                )
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                if request.headers.get("transfer-encoding"):
                    return JSONResponse(
                        status_code=411,
                        content={"detail": "Chunked request bodies are not accepted."},
                    )
                content_length = request.headers.get("content-length")
                if content_length is not None:
                    try:
                        length = int(content_length)
                    except ValueError:
                        return JSONResponse(
                            status_code=400,
                            content={"detail": "Invalid Content-Length header."},
                        )
                    is_bundle_upload = (
                        request.method == "POST"
                        and path.startswith("/api/v1/org/apps/")
                        and path.endswith("/bundle")
                    )
                    limit = settings.app_bundle_max_bytes if is_bundle_upload else settings.max_request_bytes
                    if length > limit:
                        return JSONResponse(
                            status_code=413,
                            content={"detail": "Request body is too large."},
                        )
            client = request.client.host if request.client else "unknown"
            if path in ("/api/v1/auth/register", "/api/v1/auth/register-organization"):
                allowed, retry = limiter.allow(
                    f"register:{client}", settings.register_rate_limit_per_minute
                )
            elif path.startswith("/api/v1/auth/"):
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
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), usb=(), payment=(), "
            "magnetometer=(), gyroscope=(), accelerometer=()"
        )
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        if "server" in response.headers:
            del response.headers["server"]
        if request.url.path.startswith("/api/v1/portal-apps/"):
            # Uploaded static apps run in an opaque sandbox. The frame parent
            # allow-list comes from CORS_ORIGINS. No same-origin access is given.
            origin = f"{request.url.scheme}://{request.url.netloc}"
            response.headers["Content-Security-Policy"] = portal_app_csp(settings, origin)
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
        else:
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
            if request.url.path == "/.well-known/security.txt":
                response.headers["Cache-Control"] = "public, max-age=3600"
            else:
                response.headers["Cache-Control"] = "no-store"
            response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
            response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
            response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        if settings.environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Device-ID", "X-CSRF-Token"],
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
        inspector.router,
        export.router,
        organizations.router,
        org.router,
        portal_apps.router,
        security_admin.router,
        security_admin.canary_router,
    ):
        api.include_router(router)
    app.include_router(api)

    def _health(db: Session = Depends(get_db)) -> dict[str, Any]:
        return system_health(db)

    def _clean_field(value: str) -> str:
        return value.replace("\r", "").replace("\n", "").strip()

    def _security_txt() -> PlainTextResponse:
        # Read live settings so deployments can override contact/expiry via env.
        current = get_settings()
        lines = [
            f"Contact: {_clean_field(current.security_txt_contact)}",
            f"Expires: {_clean_field(current.security_txt_expires)}",
        ]
        if current.security_txt_languages:
            lines.append(f"Preferred-Languages: {_clean_field(current.security_txt_languages)}")
        if current.security_txt_canonical:
            lines.append(f"Canonical: {_clean_field(current.security_txt_canonical)}")
        if current.security_txt_policy:
            lines.append(f"Policy: {_clean_field(current.security_txt_policy)}")
        if current.security_txt_acknowledgments:
            lines.append(f"Acknowledgments: {_clean_field(current.security_txt_acknowledgments)}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; charset=utf-8")

    def _security_txt_redirect() -> RedirectResponse:
        return RedirectResponse(url="/.well-known/security.txt", status_code=301)

    app.add_api_route("/health", _health, methods=["GET"], tags=["health"])
    app.add_api_route("/api/v1/health", _health, methods=["GET"], tags=["health"])
    app.add_api_route(
        "/.well-known/security.txt",
        _security_txt,
        methods=["GET"],
        tags=["security"],
        response_class=PlainTextResponse,
    )
    app.add_api_route(
        "/security.txt",
        _security_txt_redirect,
        methods=["GET"],
        include_in_schema=False,
    )
    return app


app = create_app()
