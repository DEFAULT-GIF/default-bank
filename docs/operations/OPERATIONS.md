# DEFAULT BANK — Operations Runbook

## 1. Local development

```bash
python -m venv .venv
python -m pip install -r backend/requirements.txt
cd frontend && npm install && cd ..
scripts/dev_backend.sh     # 127.0.0.1:8000
scripts/dev_frontend.sh    # 127.0.0.1:5173
```

Create a role for each person; do not share the seeded admin account.

Environment: copy `infrastructure/configuration/.env.example` to `.env` and export the values
(the application reads process environment variables; a `.env` loader is intentionally not
bundled to avoid hidden configuration).

## 2. Database and migrations

- Development default: SQLite at `backend/default_bank.db`. The app runs `create_all` at startup
  and `alembic upgrade head` is also supported.
- Production target: PostgreSQL.

```bash
cd backend
export DATABASE_URL="postgresql+psycopg://defaultbank:password@host:5432/default_bank"
python -m alembic upgrade head
python -m alembic current
```

To create a migration after a model change:

```bash
python -m alembic revision --autogenerate -m "describe change"
```

## 3. Docker Compose deployment

```bash
cp infrastructure/configuration/.env.example .env
# edit JWT_SECRET, SEED_ADMIN_PASSWORD, POSTGRES_PASSWORD, CORS_ORIGINS
docker compose up --build -d
docker compose logs -f backend
```

Services bind to `127.0.0.1` only: backend `:8000`, frontend `:5173`, PostgreSQL internal.
For a real server, place a TLS-terminating reverse proxy in front of the frontend and API, set
`DB_ENV=production`, and restrict `CORS_ORIGINS`.

The backend container runs `alembic upgrade head` before uvicorn starts.

## 4. Backups and restore tests

- Console: **Recovery readiness → Create backup → Restore test**.
- API: `POST /api/v1/recovery/backups`, then `POST /api/v1/recovery/backups/{id}/restore-test`.
- SQLite: uses the online backup API, records SHA-256, restore test opens the copy read-only and
  runs `PRAGMA integrity_check`.
- PostgreSQL: automatic backup is **not** implemented; the record is created as `failed` with an
  explanatory note. Use `scripts/pg_backup.sh` (custom-format dump, SHA-256 checksum, `.meta`
  JSON) in your platform backup job and record the DR test. See
  `docs/operations/CI_AND_DEPLOYMENT.md` for usage, restore and verification steps.
- Target RPO/RTO shown in the UI are configuration defaults (24h/4h); change them to match your
  institutional policy.

Operational cadence: daily backup, weekly restore test, at least yearly full DR exercise with a
recorded `dr_tests` entry.

## 5. Integrity monitoring

1. Choose `INTEGRITY_WATCH_ROOT` (defaults to the backend directory).
2. As admin: **Application integrity → Build / refresh baseline** (optionally list relative
   paths). Default watched files: `app/main.py`, `app/core/config.py`, `app/core/security.py`,
   `requirements.txt` when present.
3. As analyst/admin: **Run integrity check**. Modified or missing files create `file_change`
   events (`IN-002`) and appear in the incident/event feed.
4. After an approved change, rebuild the baseline (admin) — this is audited.

Path traversal is rejected; only files inside the watch root can be baselined.

## 6. Dependency audit (optional)

```bash
python -m pip install pip-audit
scripts/dependency_audit.sh
```

Writes `backend/reports/dependency-audit.json` and is displayed in the Integrity module.
If `pip-audit` is absent the script exits with a message and the module shows "not run".

`scripts/supply_chain_check.sh` runs both `pip-audit` and `npm audit --omit=dev` and writes
`backend/reports/dependency-audit.json` and `backend/reports/npm-audit.json`. It exits non-zero
when a tool is missing or a finding is reported. Setup and CI details:
`docs/operations/CI_AND_DEPLOYMENT.md`.

## 7. Audit trail

- Verify regularly: `GET /api/v1/audit/verify` or the Audit page button.
- A valid chain reports the number of entries and the head hash.
- Export CSV/JSON before maintenance or retention purges and store it off-system.
- If the chain is invalid at an entry ID, treat it as a security incident: preserve the
  database, review access to the DB host, and restore from the last trusted backup.

## 8. Detection tuning

- Admin: **Risk → Detection rules and weights**. Weight 0–3, or disable a rule. Every change is
  audited (`risk.rule_updated`).
- Analysts label assessments as true/false positive; metrics appear in Risk overview and
  `/api/v1/risk/metrics`.
- After changing weights, re-run representative scenarios and check that expected rules still
  fire.

## 9. Incident response procedure

1. Open incident from alert/dashboard.
2. Triage: confirm evidence, update status, assign analyst.
3. Request actions in the incident (analyst/admin).
4. A different administrator approves or rejects.
5. Execute approved actions (simulated in this build; real institutions perform the actual
   action in their banking systems and record the result).
6. Resolve/close with summary; export audit records.

Victim-facing immediate steps are in `docs/security/INCIDENT_PLAYBOOK.md`.

## 10. Health and troubleshooting

| Symptom | Check |
|---------|-------|
| Frontend shows "Cannot reach the backend API" | Backend running? `curl http://127.0.0.1:8000/health`; CORS includes the console origin; `VITE_API_URL` correct |
| 401 on every call | Token expired or session revoked; sign in again |
| 423 on login | Lockout after failed attempts; wait `LOGIN_LOCKOUT_MINUTES` or admin resets `locked_until` in DB |
| 429 responses | Rate limit hit; tune `RATE_LIMIT_PER_MINUTE` / `AUTH_RATE_LIMIT_PER_MINUTE`, check `RATE_LIMIT_STORE`, or wait |
| 403 "MFA enrolment is required" | The role requires MFA (`MFA_REQUIRED_ROLES`) and the account has not enrolled yet; complete MFA setup or log in again with the code |
| 403 "CSRF check failed" | Browser cookie requests to state-changing routes need the `X-CSRF-Token` header from the `db_csrf` cookie; reload the console and sign in again. API clients can use `Authorization: Bearer` |
| Uploaded app stays "pending" | A bundle only opens after a different organization administrator approves it; ask a second org admin to select **Approve publish** |
| Backup says failed on PostgreSQL | Expected: automatic backup supports SQLite only |
| Integrity check says file not found | Path must be relative to the watch root and exist |
| Alembic "Can't locate revision" | Run from `backend/` where `alembic.ini` lives; check `migrations/versions` |

Logs: uvicorn stdout/stderr; the application does not log secrets or request bodies.

## 11. Tests

```bash
scripts/test.sh                       # backend pytest suite
TEST_POSTGRES_URL=postgresql+psycopg://... scripts/test.sh tests/test_platform_postgres.py
cd frontend && npm run build          # TypeScript check + production build
python simulation/runner/evaluate_phishing.py
python simulation/runner/run_scenario.py --scenario all   # needs running backend
scripts/supply_chain_check.sh         # pip-audit + npm audit reports
```

## 12. Mandatory MFA policy

- Set `MFA_REQUIRED_ROLES` (comma-separated). In production (`DB_ENV=production`) the default is
  `admin,analyst`; in development the default is empty. Compose sets it to `admin,analyst`.
- A user in a required role who has not enrolled gets a restricted session after the password
  check. Only MFA setup/enable, profile and logout work; other routes return `403`.
- After MFA is enabled the restricted session is upgraded to a full session and the console
  continues. On later logins the TOTP code is required.
- Required roles cannot disable MFA (`403`). To remove the requirement, change
  `MFA_REQUIRED_ROLES` and restart the backend.

## 13. Outbound SIEM export

- Admin or auditor: `GET /api/v1/export/events?format=cef|jsonl` with optional `limit`, `module`
  and `min_risk`. Every export writes an `export.events` audit entry.
- Syslog forwarding over UDP is off by default. Set `SYSLOG_HOST` (and `SYSLOG_PORT`) and call
  with `format=cef&forward=true` to send the exported lines.
- See `docs/operations/EXPORT.md` for format details, escaping rules and limitations.

## 14. CI, deployment and backup scripts

- CI workflow: `.github/workflows/ci.yml` (backend tests, SQLite migration, phishing evaluation,
  frontend build, PostgreSQL job, non-blocking dependency audit).
- `scripts/pg_backup.sh`: PostgreSQL custom-format backup with checksum and metadata.
- Setup, local equivalents and the "not verified here" list are in
  `docs/operations/CI_AND_DEPLOYMENT.md`.

## 15. Security program operations

- **Production startup checks:** with `DB_ENV=production` the app refuses weak/default
  secrets, SQLite, `MFA_REQUIRED_ROLES` without `admin` and `org_admin`, and a non-HTTPS
  `APPS_PUBLIC_ORIGIN`. See `docs/security/SECURITY_PROGRAM.md` for the full 13-point plan
  and what still needs people or external providers.
- **Access review:** `GET /api/v1/admin/security/access-review` (admin) lists accounts, roles,
  MFA state, live sessions and risk flags. Run it monthly and remove stale accounts.
- **Emergency kill switch:** `POST /api/v1/admin/security/emergency/revoke-sessions` with
  `{ "reason": "..." }` (all users) or `{ "reason": "...", "organization_id": "..." }`
  (one bank). Every token is invalidated at once and `security.emergency.revoke_all` is
  audited. The calling admin must sign in again afterwards.
- **New-device alerts:** a login from a new IP/browser pair writes `auth.login_new_device`
  and a high-severity identity event. Send these to the SIEM and review them.
- **Honeytokens:** set `HONEYTOKEN_EMAILS` to decoy addresses (never real users). Login
  attempts write `security.honeytoken.tripped` and always fail. The decoy paths
  `/api/v1/_canary/admin/export-keys` and `/api/v1/_canary/db-dump` always return `404` and
  write the same audit action. Alert on both.
- **Separate app host:** set `APPS_PUBLIC_ORIGIN=https://apps.example.com` and route
  `/api/v1/portal-apps/` on that host. See `docs/operations/EDGE_PROTECTION.md` and
  `infrastructure/edge/nginx-edge.conf.example`. Never send cookies to the app host.
- **Database isolation:** production requires PostgreSQL. See
  `docs/security/DATABASE_ISOLATION.md` and `infrastructure/postgres/rls_hardening.sql`
  (template; the request-level tenant setting must be added before enabling RLS).
- **Backup drills:** run `.venv/Scripts/python.exe scripts/restore_drill.py` for SQLite and
  the PostgreSQL restore steps in `docs/operations/BACKUP_RESTORE_DRILL.md` weekly. Keep
  immutable off-site copies.
- **Supply chain and releases:** see `docs/operations/RELEASE_AND_SUPPLY_CHAIN.md`. The new
  `security.yml` workflow has not been run on GitHub yet; check its first run.
- **Not completed in code:** passkeys/WebAuthn, external WAF/DDoS setup, KMS/vault, SIEM
  ingestion, external penetration test/bug bounty, staff training and tabletop drills.
  These require accounts, suppliers or people and are listed with owners in
  `docs/security/SECURITY_PROGRAM.md`.

## 16. Accounts, sign-up and bank/office organizations

- **Self-sign-up**: a person uses **Create account** on the login page. The account is created
  as an inactive `viewer`. An administrator opens **Administration → Users and roles** and
  enables the account (and optionally changes the role). Nothing else is granted automatically.
- **Bank/office application**: a bank or office uses **Register bank / office** on the login
  page. This creates a `pending` organization and an inactive `org_admin` user.
- **Approval**: an administrator opens **Administration → Organizations** and selects
  **Approve** or **Reject**. Approving activates waiting `org_admin` accounts and records the
  approver. The organization administrator signs in, completes MFA when required, and adds
  staff (`org_analyst`, `org_viewer`, `org_admin`) from the organization portal.
- **Suspension**: **Suspend** disables all users of the organization and revokes their sessions
  immediately. **Approve** again reactivates the waiting organization administrator.
- **Isolation**: organization accounts only use the organization portal and only see their own
  organization's events, incidents and users. Platform routes return `403` for them.
- **Settings**: `REGISTRATION_ENABLED` (default `1`; set `0` to close sign-up), `REGISTER_RATE_LIMIT_PER_MINUTE`
  (default `5` per IP per minute), `MAX_REQUEST_BYTES` (default `65536`), and add
  `org_admin,org_analyst` to `MFA_REQUIRED_ROLES` when organization staff must use MFA
  (production default includes them).
- **Bank apps**: an `org_admin` opens **Bank apps → Manage apps** in the organization portal
  and adds an app name and a public HTTPS address, or uploads the whole static app as a ZIP
  (max 5 MB, max 300 files, `index.html` at the top level, static web files only). The ZIP is
  scanned without execution: high-risk findings (malware signature, crypto-mining name,
  `eval`/`new Function`, external or script form action) reject the upload. Other risky
  patterns are stored as warnings for review. Every upload or replacement starts as
  **pending**; a second `org_admin` (not the uploader) must select **Approve publish** or
  **Reject**. Only approved bundles launch, download or appear to non-admin members.
  Members open the app inside the portal in a sandboxed frame from a short-lived signed
  launch link. The sandbox does not give the app access to the console session. Admins can
  disable or remove apps. Admins and analysts can download a bank-branded ZIP
  (`<organization-slug>-<app-slug>.zip`) with a checksum manifest only after approval. The
  scan is a pattern check, not antivirus; reviewers must still inspect the app. Use a separate
  domain and a reverse proxy/WAF in production.
- **Built-in demo apps**: on **Manage apps**, admins can import **Demo Mobile Banking**,
  **Demo Transfer Desk** or **Demo Spending Insights**. They contain fake data only and carry
  a **Demo · No real money** banner. Importing uses the same ZIP validation, security scan and
  two-admin approval as an upload (`is_demo = true`, starts `pending`). They are samples for
  showing the portal; they do not connect to any bank.
- **Bank app storage**: uploaded files go to `APP_BUNDLE_DIR` (default `backend/portal_app_data`;
  Compose uses a private volume at `/data/portal-apps`). Back up this directory with the
  database. Deleting an app or its bundle removes the stored files.
- **Browser sessions**: the console keeps the session token in an HttpOnly, SameSite=Strict
  cookie (Secure when `DB_ENV=production`). Page scripts cannot read it. The console reads the
  `db_csrf` cookie and sends `X-CSRF-Token` on state-changing requests. API clients can still
  use `Authorization: Bearer`. Deploy the console and API on the same site; a cross-site split
  needs a reviewed cookie and CSRF design. Rotating `JWT_SECRET` makes existing TOTP
  enrolments unreadable because MFA secrets are encrypted with a derived key.
- **Audit actions**: `auth.register`, `organization.applied`, `organization.updated`,
  `org.event.ingested`, `org.user.created`, `org.user.updated`, `org.app.created`,
  `org.app.updated`, `org.app.deleted`, `org.app.bundle_uploaded`, `org.app.bundle_approved`,
  `org.app.bundle_rejected`, `org.app.bundle_deleted`, `org.app.downloaded`.
