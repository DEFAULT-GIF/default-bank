"""Application configuration, loaded from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_DIR = BACKEND_DIR.parent

DEFAULT_JWT_SECRET = "dev-only-change-me-before-any-real-use"
DEFAULT_SEED_ADMIN_PASSWORD = "ChangeMe!DefaultBank1"
INSECURE_JWT_SECRETS = frozenset({DEFAULT_JWT_SECRET, "unit-test-secret-key", "secret", "changeme", ""})


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    app_name: str
    environment: str
    database_url: str
    jwt_secret: str
    access_token_minutes: int
    pbkdf2_iterations: int
    login_max_failures: int
    login_lockout_minutes: int
    rate_limit_per_minute: int
    auth_rate_limit_per_minute: int
    cors_origins: list[str]
    watch_root: str
    backup_dir: str
    incident_auto_threshold: float
    correlation_window_minutes: int
    correlation_min_events: int
    detection_window_minutes: int
    protected_brands: list[str]
    protected_domains: list[str]
    seed_admin_email: str
    seed_admin_password: str
    seed_demo_data: bool
    max_metadata_bytes: int
    mfa_required_roles: list[str]
    rate_limit_store: str
    syslog_host: str
    syslog_port: int
    registration_enabled: bool
    register_rate_limit_per_minute: int
    max_request_bytes: int
    inspector_max_bytes: int
    app_bundle_dir: str
    app_bundle_max_bytes: int
    app_bundle_max_uncompressed_bytes: int
    portal_app_token_minutes: int
    apps_public_origin: str
    honeytoken_emails: list[str]
    webauthn_rp_id: str
    webauthn_rp_name: str
    webauthn_origins: list[str]
    webauthn_challenge_ttl_seconds: int


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    db_url = os.environ.get(
        "DATABASE_URL", f"sqlite:///{(BACKEND_DIR / 'default_bank.db').as_posix()}"
    )
    environment = os.environ.get("DB_ENV", "development")
    default_mfa_roles = (
        "admin,analyst,org_admin,org_analyst" if environment == "production" else ""
    )
    rate_limit_store = os.environ.get("RATE_LIMIT_STORE", "memory").strip().lower()
    if rate_limit_store not in ("memory", "database"):
        rate_limit_store = "memory"
    return Settings(
        app_name="DEFAULT BANK",
        environment=environment,
        database_url=db_url,
        jwt_secret=os.environ.get("JWT_SECRET", DEFAULT_JWT_SECRET),
        access_token_minutes=int(os.environ.get("ACCESS_TOKEN_MINUTES", "60")),
        pbkdf2_iterations=int(os.environ.get("PBKDF2_ITERATIONS", "600000")),
        login_max_failures=int(os.environ.get("LOGIN_MAX_FAILURES", "5")),
        login_lockout_minutes=int(os.environ.get("LOGIN_LOCKOUT_MINUTES", "15")),
        rate_limit_per_minute=int(os.environ.get("RATE_LIMIT_PER_MINUTE", "240")),
        auth_rate_limit_per_minute=int(os.environ.get("AUTH_RATE_LIMIT_PER_MINUTE", "20")),
        cors_origins=_csv(
            os.environ.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
        ),
        watch_root=os.environ.get("INTEGRITY_WATCH_ROOT", str(BACKEND_DIR)),
        backup_dir=os.environ.get("BACKUP_DIR", str(BACKEND_DIR / "backups")),
        incident_auto_threshold=float(os.environ.get("INCIDENT_AUTO_THRESHOLD", "70")),
        correlation_window_minutes=int(os.environ.get("CORRELATION_WINDOW_MINUTES", "15")),
        correlation_min_events=int(os.environ.get("CORRELATION_MIN_EVENTS", "3")),
        detection_window_minutes=int(os.environ.get("DETECTION_WINDOW_MINUTES", "10")),
        protected_brands=_csv(
            os.environ.get("PROTECTED_BRANDS", "defaultbank,defaultbankbd")
        ),
        protected_domains=_csv(
            os.environ.get(
                "PROTECTED_DOMAINS", "defaultbank.com.bd,defaultbank.com,defaultbank.example"
            )
        ),
        seed_admin_email=os.environ.get("SEED_ADMIN_EMAIL", "admin@defaultbank.local"),
        seed_admin_password=os.environ.get("SEED_ADMIN_PASSWORD", DEFAULT_SEED_ADMIN_PASSWORD),
        seed_demo_data=os.environ.get("SEED_DEMO_DATA", "0") == "1",
        max_metadata_bytes=int(os.environ.get("MAX_METADATA_BYTES", "16384")),
        mfa_required_roles=_csv(os.environ.get("MFA_REQUIRED_ROLES", default_mfa_roles)),
        rate_limit_store=rate_limit_store,
        syslog_host=os.environ.get("SYSLOG_HOST", "").strip(),
        syslog_port=int(os.environ.get("SYSLOG_PORT", "514")),
        registration_enabled=os.environ.get("REGISTRATION_ENABLED", "1") == "1",
        register_rate_limit_per_minute=int(os.environ.get("REGISTER_RATE_LIMIT_PER_MINUTE", "5")),
        max_request_bytes=int(os.environ.get("MAX_REQUEST_BYTES", "65536")),
        inspector_max_bytes=int(os.environ.get("INSPECTOR_MAX_BYTES", "32768")),
        app_bundle_dir=os.environ.get("APP_BUNDLE_DIR", str(BACKEND_DIR / "portal_app_data")),
        app_bundle_max_bytes=int(os.environ.get("APP_BUNDLE_MAX_BYTES", str(5 * 1024 * 1024))),
        app_bundle_max_uncompressed_bytes=int(
            os.environ.get("APP_BUNDLE_MAX_UNCOMPRESSED_BYTES", str(20 * 1024 * 1024))
        ),
        portal_app_token_minutes=int(os.environ.get("PORTAL_APP_TOKEN_MINUTES", "10")),
        apps_public_origin=os.environ.get("APPS_PUBLIC_ORIGIN", "").strip().rstrip("/"),
        honeytoken_emails=[item.lower() for item in _csv(os.environ.get("HONEYTOKEN_EMAILS", ""))],
        webauthn_rp_id=os.environ.get("WEBAUTHN_RP_ID", "localhost").strip(),
        webauthn_rp_name=os.environ.get("WEBAUTHN_RP_NAME", "DEFAULT BANK").strip(),
        webauthn_origins=_csv(
            os.environ.get(
                "WEBAUTHN_ORIGINS",
                ""
                if environment == "production"
                else os.environ.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"),
            )
        ),
        webauthn_challenge_ttl_seconds=int(os.environ.get("WEBAUTHN_CHALLENGE_TTL_SECONDS", "300")),
    )


def security_configuration_errors(settings: Settings) -> list[str]:
    """Return configuration errors that must block startup in production."""
    if settings.environment != "production":
        return []
    errors: list[str] = []
    secret = settings.jwt_secret or ""
    if len(secret) < 32 or secret in INSECURE_JWT_SECRETS:
        errors.append(
            "JWT_SECRET must be at least 32 characters and must not be a default or test value."
        )
    if settings.seed_admin_password == DEFAULT_SEED_ADMIN_PASSWORD or len(settings.seed_admin_password) < 12:
        errors.append("SEED_ADMIN_PASSWORD must be changed from the default in production.")
    if not settings.database_url.startswith(("postgresql", "postgres")):
        errors.append("DATABASE_URL must be PostgreSQL in production for tenant isolation.")
    if not {"admin", "org_admin"} <= set(settings.mfa_required_roles):
        errors.append("MFA_REQUIRED_ROLES must include admin and org_admin in production.")
    origin = settings.apps_public_origin
    if origin and (not origin.startswith("https://") or len(origin) <= len("https://")):
        errors.append("APPS_PUBLIC_ORIGIN must be a valid https:// origin in production.")
    if not (5 <= settings.access_token_minutes <= 120):
        errors.append("ACCESS_TOKEN_MINUTES must be between 5 and 120 in production.")
    for cors_origin in settings.cors_origins:
        parsed = urlparse(cors_origin)
        if cors_origin == "*" or parsed.scheme not in ("http", "https") or not parsed.hostname:
            errors.append("CORS_ORIGINS must list exact http(s) origins, without a wildcard, in production.")
            break
        is_local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if parsed.scheme != "https" and not is_local:
            errors.append("CORS_ORIGINS must use https:// for every non-local origin in production.")
            break
    rp_id = settings.webauthn_rp_id
    if not rp_id or "://" in rp_id or "/" in rp_id or "*" in rp_id or any(ch.isspace() for ch in rp_id):
        errors.append("WEBAUTHN_RP_ID must be a bare domain name in production.")
    for wa_origin in settings.webauthn_origins:
        parsed_wa = urlparse(wa_origin)
        if (
            wa_origin == "*"
            or parsed_wa.scheme != "https"
            or not parsed_wa.hostname
            or parsed_wa.username
            or parsed_wa.password
            or parsed_wa.path not in ("", "/")
            or parsed_wa.query
            or parsed_wa.fragment
            or "*" in wa_origin
        ):
            errors.append("WEBAUTHN_ORIGINS must list exact https:// origins, without paths or wildcards, in production.")
            break
    return errors
