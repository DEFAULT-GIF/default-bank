# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately. Open a GitHub issue only for
non-sensitive topics, or use GitHub private vulnerability reporting on this repository.

Include:
- affected version or commit,
- steps to reproduce,
- impact,
- any suggested fix.

Do not test against systems you do not own or have written permission to test.
Do not include real customer data, credentials or stolen data in a report.

## Scope

This repository is a defensive research demonstration. The following are security
properties of the platform:

- Passwords: PBKDF2-HMAC-SHA256 with per-user salt. Default 600,000 iterations.
- Tokens: HMAC-SHA256 signed access tokens with expiry, session records, revocation and
  per-user token versioning.
- MFA: TOTP (RFC 6238) implementation in `backend/app/core/security.py`.
- RBAC: `admin`, `analyst`, `auditor`, `viewer`, enforced by FastAPI dependencies.
- Audit: SHA-256 hash chain over audit entries with verification endpoint.
- Validation: Pydantic input schemas, metadata size limit, entity ID allow-list.
- Rate limiting: in-memory sliding window; stricter limits on `/api/v1/auth/*`.
- Headers: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Content-Security-Policy`, `Permissions-Policy`, `Cache-Control`, HSTS in production mode.
- Secrets: environment variables only. No secret values are sent to the frontend.

## Security limitations

- Not independently audited or certified.
- Single-process rate limiter and session checks; use shared storage behind multiple instances.
- Access tokens are stored in browser local storage (XSS exposure). A production deployment
  should use hardened cookie handling or a backend-for-frontend token pattern.
- Automatic backups only support SQLite development databases.
- Consequential response actions are simulated and never call external systems.
- No connection to SWIFT, core banking, card networks, payment switches or real customer data.

## Deployment hardening checklist

- [ ] Set strong, unique `JWT_SECRET`.
- [ ] Change `SEED_ADMIN_PASSWORD` before first start; never keep the default.
- [ ] Use PostgreSQL (`DATABASE_URL`) and run `alembic upgrade head`.
- [ ] Terminate TLS at a trusted reverse proxy; set `DB_ENV=production` to enable HSTS.
- [ ] Restrict `CORS_ORIGINS` to the exact console origin.
- [ ] Restrict network access to the API and database.
- [ ] Enable MFA for all administrator and analyst accounts.
- [ ] Configure backup storage, run backups, and record restore tests.
- [ ] Run `scripts/dependency_audit.sh` with `pip-audit` installed and review results.
- [ ] Review audit logs and verify the audit chain regularly.
- [ ] Replace the in-memory rate limiter with a shared store for multiple instances.
