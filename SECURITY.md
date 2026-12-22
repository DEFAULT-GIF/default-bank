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

- Passwords: memory-hard scrypt with per-user salt; legacy PBKDF2 hashes still verify and
  upgrade to scrypt on the next login.
- Tokens: HMAC-SHA256 signed access tokens with expiry, session records, revocation and
  per-user token versioning. Browser sessions use HttpOnly, SameSite=Strict cookies plus a
  per-session CSRF header on state-changing requests; no token in `localStorage`.
- MFA: TOTP (RFC 6238) with single-use codes; secrets encrypted at rest with AES-256-GCM.
  Privileged roles must enrol MFA in production.
- RBAC: `admin`, `analyst`, `auditor`, `viewer`, plus organization roles, enforced by
  FastAPI dependencies.
- Audit: SHA-256 hash chain over audit entries with verification endpoint.
- Monitoring: new-device login alerts, admin access-review endpoint, emergency session
  revocation (kill switch), honeytoken logins and canary routes.
- Validation: Pydantic input schemas, metadata size limit, entity ID allow-list.
- Rate limiting: sliding window; stricter limits on `/api/v1/auth/*`; shared database store
  option for multiple instances.
- Headers: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Content-Security-Policy`, `Permissions-Policy`, `Cache-Control`, COOP/CORP,
  `X-Permitted-Cross-Domain-Policies`, HSTS in production mode.
- Secrets: environment variables only. No secret values are sent to the frontend.
- Program: see `docs/security/SECURITY_PROGRAM.md` for the 13-point hardening plan, external
  actions still pending (passkeys, pen test, bug bounty, WAF, KMS, SIEM, training), and
  `docs/security/SECURITY_CONTROLS.md` for control-to-test mapping.

## Security limitations

- Not independently audited, penetration-tested or certified yet. A penetration test and bug
  bounty must be arranged before real use.
- Single-process session checks; use the shared database rate-limit store behind multiple
  instances.
- Passkeys/WebAuthn are not built yet; TOTP MFA is the current strong factor.
- Automatic backups only support SQLite development databases; PostgreSQL uses
  `scripts/pg_backup.sh` and needs a tested off-site restore routine.
- Row-level security and edge WAF/DDoS settings are templates only, not active deployments.
- Consequential response actions are simulated and never call external systems.
- No connection to SWIFT, core banking, card networks, payment switches or real customer data.

## Deployment hardening checklist

- [ ] Set strong, unique `JWT_SECRET` in a vault/secrets manager; never commit it.
- [ ] Change `SEED_ADMIN_PASSWORD` before first start; never keep the default.
- [ ] Use PostgreSQL (`DATABASE_URL`) and run `alembic upgrade head`; production startup
      refuses SQLite.
- [ ] Keep `admin` and `org_admin` in `MFA_REQUIRED_ROLES`; production startup refuses
      without them.
- [ ] Set `APPS_PUBLIC_ORIGIN` to a separate HTTPS app host and route it in the reverse proxy.
- [ ] Run `scripts/restore_drill.py` and a PostgreSQL restore drill; keep immutable off-site
      backups.
- [ ] Configure SIEM alerts for `security.honeytoken.tripped`, `auth.login_new_device`,
      `security.emergency.revoke_all` and failed MFA bursts.
- [ ] Terminate TLS at a trusted reverse proxy; set `DB_ENV=production` to enable HSTS.
- [ ] Restrict `CORS_ORIGINS` to the exact console origin.
- [ ] Restrict network access to the API and database.
- [ ] Enable MFA for all administrator and analyst accounts.
- [ ] Configure backup storage, run backups, and record restore tests.
- [ ] Run `scripts/dependency_audit.sh` with `pip-audit` installed and review results.
- [ ] Review audit logs and verify the audit chain regularly.
- [ ] Replace the in-memory rate limiter with a shared store for multiple instances.
