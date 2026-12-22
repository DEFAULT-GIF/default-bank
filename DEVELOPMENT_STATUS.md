# Development Status

Last updated: 2026-12-22 (after demo apps and security program controls: access review, kill switch, new-device alerts, honeytokens, separate app origin, CI security workflow and runbooks)

## Completed components

| Area | Status | Notes |
|------|--------|-------|
| Repository, architecture, threat model and data design | Complete | See `docs/architecture/` |
| Core infrastructure (config, DB, security, rate limit) | Complete | SQLite default, PostgreSQL through `DATABASE_URL` |
| Authentication, MFA (TOTP), lockout, sessions, RBAC | Complete | Routes in `app/api/routes/auth.py`, `users.py` |
| Unified event pipeline (validate, normalise, store, detect, assess, correlate, incident) | Complete | `app/events/pipeline.py` |
| Identity, Phishing, Transaction, Integrity, API, Network, Endpoint modules | Complete | Services, routes and deterministic rules |
| Intelligence (indicators, correlation, timelines) | Complete | `INTL-CORR` correlation rule |
| Risk engine (weights, explanations, feedback metrics) | Complete | Probabilistic OR combination |
| Response (incidents, recommendations, evidence, approval workflow) | Complete | Four-eyes approval; actions simulated |
| Audit (hash chain, verify, export) | Complete | Tamper detection tested |
| Recovery (backup, restore test, DR records, health) | Complete | SQLite automatic backup; PostgreSQL reports honestly that automatic backup is unsupported |
| Security operations console (15 sections + MFA enrolment screen) | Complete | Real backend data, filters, search, pagination, drill-down, role-aware controls |
| Mandatory MFA policy for privileged roles | Complete | `MFA_REQUIRED_ROLES` (default `admin,analyst,org_admin,org_analyst` in production); restricted session until enrolment; MFA cannot be disabled for required roles |
| Self-service sign-up | Complete | `POST /auth/register` creates an inactive read-only viewer; platform admin activates it |
| Bank/office workspaces | Complete | Organization application, admin approval/suspension, isolated organization portal with `org_admin`, `org_analyst`, `org_viewer` |
| Bank apps in organization portal | Complete | `OrganizationApp` model and `/org/apps` routes; org admins add up to 20 apps with an HTTPS link and/or upload the whole static app ZIP; members open apps in a sandboxed frame; URL rules block non-HTTPS, credentials, IP addresses, local/internal hosts, non-standard ports and links to this platform; audited `org.app.*`; migration `d5b8f0e2c3a4`; UI not viewed in a browser |
| Bank app bundles, signed hosting and branded download | Complete | `POST/DELETE /org/apps/{id}/bundle`, `POST /org/apps/{id}/launch`, `GET /org/apps/{id}/download`, `/api/v1/portal-apps/{signed-token}/...`; safe ZIP parsing (static files only, `index.html`, caps, no traversal/symlinks/hidden/server code), disk storage under `APP_BUNDLE_DIR`, sandbox CSP without same-origin, `frame-ancestors` from `CORS_ORIGINS`, 10-minute signed launch links, ZIP download named `<organization-slug>-<app-slug>.zip` with checksum manifest, audits; migration `d6c9a1f3e4b5` |
| Cookie sessions, CSRF protection, scrypt and encrypted MFA secrets | Complete | Login sets HttpOnly SameSite=Strict `db_session` and readable `db_csrf`; unsafe cookie requests need `X-CSRF-Token`; Bearer API clients unchanged; scrypt password hashing with PBKDF2 upgrade at login; TOTP secrets AES-256-GCM encrypted at rest; migration `f7a1b3c5d6e8`; tests and browser checks at 390px and 1280px |
| Bank app static security scan and two-person publish approval | Complete | `scan_bundle` blocks malware signatures, crypto-mining names, `eval`/`new Function`, external/script form actions; stores review warnings; uploads start `pending`; a different `org_admin` must approve or reject; only approved bundles launch, download, appear to members or serve; audited; UI Approve/Reject controls |
| Built-in demo banking apps | Complete | Three static demo apps (`mobile-banking`, `transfer-desk`, `spending-insights`) in `app/services/demo_apps.py`; import builds a ZIP in memory and reuses validation, security scan, storage, pending status and two-admin approval; `is_demo` flag via migration `a1b2c3d4e5f6`; labelled Demo · No real money; audited; tests and browser checks at 390px and 1280px |
| Security program controls | Complete in repo; external items pending | Production refuses non-PostgreSQL DB, missing `admin`/`org_admin` MFA policy and non-HTTPS `APPS_PUBLIC_ORIGIN`; `GET /admin/security/access-review`; `POST /admin/security/emergency/revoke-sessions` kill switch; `auth.login_new_device` alerts with user-agent hash; `HONEYTOKEN_EMAILS` login trips and `/_canary/*` decoy routes write `security.honeytoken.tripped`; COOP/CORP headers; `APPS_PUBLIC_ORIGIN` launch links; tests in `test_security_program.py`. Passkeys, external WAF, KMS, SIEM, pen test, bug bounty, training and drills still need outside action (see `docs/security/SECURITY_PROGRAM.md`) |
| CI security workflow and supply chain | Written, not run on GitHub yet | `.github/workflows/security.yml` adds CodeQL, Gitleaks, blocking `pip-audit`, Bandit, blocking `npm audit --omit=dev`, SBOMs and Trivy; `ci.yml` audit job is now blocking; policy in `docs/operations/RELEASE_AND_SUPPLY_CHAIN.md` |
| Restore drill script and runbooks | Complete | `scripts/restore_drill.py` passed locally on `backend/default_bank.db` (integrity ok, 3 users, 45 audit logs, 4 apps); plus `docs/operations/BACKUP_RESTORE_DRILL.md`, `EDGE_PROTECTION.md`, `docs/security/DATABASE_ISOLATION.md`, `SECURITY_PROGRAM.md`; nginx edge and PostgreSQL RLS files are templates only |
| Frontend dependency upgrade | Complete | React 19.3.1, Vite 8.4.5, plugin-react 6.3.1, types 19.x; `npm audit` 0 vulnerabilities; GitHub Dependabot 0 open alerts; build passes |
| Request-abuse protection | Complete | Per-IP sliding windows, stricter registration limit, 64 KiB body cap (`MAX_REQUEST_BYTES`), optional shared database store, account lockout |
| Shared rate-limit store option | Complete | `RATE_LIMIT_STORE=database` stores windows in `rate_limit_hits`; memory fallback when the store is unavailable |
| Outbound SIEM export (CEF and JSON Lines) | Complete | `GET /api/v1/export/events` admin/auditor only, audited, opt-in UDP syslog forwarding |
| Offline artifact inspector | Complete | `POST /api/v1/inspector/analyze` + console page; offline analysis of messages/scripts/files, no execution or network, raw content not stored, `INTL-ART` rule, audited |
| Attack-pattern replay | Complete | `simulation/attack_patterns.json`, `/api/v1/simulation/attack-patterns*`, admin replay panel; synthetic lab replay with rule coverage and gap report, audited |
| TOTP replay protection | Complete | `User.totp_last_counter`; reused TOTP code rejected at login (`401`); migration `c4a7e9d1b2f3` |
| Production startup secret guard | Complete | `DB_ENV=production` refuses weak/default `JWT_SECRET` (<32 chars or default/test value) and default `SEED_ADMIN_PASSWORD` |
| Chunked request rejection | Complete | Requests with `Transfer-Encoding` rejected with `411` |
| CI workflow | Written | `.github/workflows/ci.yml`: backend, frontend, PostgreSQL and non-blocking audit jobs |
| PostgreSQL backup script | Complete | `scripts/pg_backup.sh` (dump, SHA-256, `.meta`); real `pg_dump` run not available here |
| Supply-chain check script | Complete | `scripts/supply_chain_check.sh` (pip-audit, npm audit, JSON reports) |
| Simulation scenarios (10) and runner CLI | Complete | `simulation/scenarios.json`, `simulation/runner/` |
| Phishing evaluation dataset and CLI | Complete | 26 labeled URLs |
| Alembic migrations | Complete | Initial schema, tested against a fresh SQLite database |
| Docker Compose and Dockerfiles | Written, not built | Docker was not installed on the development machine |
| CI/deployment and export documentation | Complete | `docs/operations/CI_AND_DEPLOYMENT.md`, `docs/operations/EXPORT.md` |
| Documentation | Complete | README, architecture, threat model, security controls, API, operations, playbook |

## Incomplete or not verified

- **Docker images / PostgreSQL runtime**: Dockerfiles and `docker-compose.yml` are written, but
  Docker was not available in this environment, so the images and the Compose stack were not
  built or started locally. PostgreSQL itself **was** verified in CI: the `postgres` job (PostgreSQL
  16 service) applied `alembic upgrade head` and passed `tests/test_platform_postgres.py` in
  GitHub Actions run 50747777529 on commit `1d66dae`. The same test skips without
  `TEST_POSTGRES_URL` in the local SQLite suite.
- **Dependency vulnerability audit**: `scripts/dependency_audit.sh` and
  `scripts/supply_chain_check.sh` require `pip-audit`, which is not installed in the project
  environment, so the Python audit was not run and no Python audit results are claimed; the
  INTEGRITY module reports "not run" until a report exists. The CI `audit` job is now blocking.
  `npm audit` (all dependencies) now reports 0 vulnerabilities after React 19.3.1, Vite 8.4.5
  and plugin-react 6.3.1; GitHub Dependabot shows 0 open alerts at every severity. The backend
  now also requires `cryptography` (installed locally as 50.0.2), which CI installs from
  `requirements.txt`.
- **GitHub Actions run**: run 50750243445 on commit `3277e00` passed all four original jobs.
  The latest demo-app commits and the new security program changes (including
  `.github/workflows/security.yml` and the blocking audit job) were pushed after this update;
  check the newest runs on GitHub. The new security workflow has not been run yet.
- **External security actions still open**: passkeys/WebAuthn, independent penetration test,
  bug bounty program, commercial WAF/DDoS and separate app DNS/TLS, KMS/vault, off-site SIEM
  ingestion and WORM audit storage, real PostgreSQL restore drill, branch protection
  settings, release signing, staff training, phishing drills and incident tabletops. See
  `docs/security/SECURITY_PROGRAM.md`.
- **Real `pg_dump` backup**: the script error paths and output files were tested with a stub
  `pg_dump`; a real PostgreSQL dump/restore was not run.
- **Latency, throughput and availability benchmarks**: not measured, so not reported.
- **Frontend/backend integration in an automated browser test**: the console build passes
  (`tsc --noEmit` and `vite build`) and was exercised manually through the preview; there is no
  Playwright/Cypress suite.
- **Email or chat notifications**: not implemented (no paid or external services are required).
- **Refresh tokens / token rotation**: current design uses short-lived access tokens plus
  server-side session records and revocation; no refresh token flow.
- **Syslog forwarding transport**: UDP only, no delivery guarantee or TLS; use a local relay for
  reliable or encrypted delivery.

## Test results

Command: `cd backend && python -m pytest` (2026-12-22)

- **66 passed, 1 skipped, 0 failed** (the skipped test is `test_platform_postgres.py`, which needs
  `TEST_POSTGRES_URL`; two environment deprecation warnings from the HTTP test client and Alembic).
- Coverage areas: auth, MFA lifecycle, lockout, session revocation, RBAC, password policy,
  mandatory MFA policy (restricted enrolment session, session upgrade, MFA disable block),
  database-backed shared rate limiter and fallback, event validation, identity/API/endpoint/
  transaction rules, risk rule weights, analyst feedback metrics, audit chain validity and
  tamper detection, audit export, integrity baseline/check and path-traversal protection,
  backup/restore test, incident workflow and four-eyes approval, indicator matching, all
  simulation scenarios, correlation event creation, Alembic migration, CEF/JSONL export,
  export roles/filters/audit, syslog disabled by default and loopback UDP forwarding,
  self-signup pending approval, organization application/approval/suspension, organization
  tenant isolation (events, incidents, users), org role limits, registration rate limit,
  registration disabled option and oversized request rejection, offline artifact inspector,
  attack-pattern replay and gap comparison, TOTP replay blocking, production startup secret
  checks, chunked request rejection, organization bank apps (CRUD, roles, tenant isolation,
  URL safety, limit and audits), and uploaded app bundles (safe ZIP rules, size limits, signed
  launch tokens, sandbox CSP, path fallback, branded download, checksum manifest, audits),
  bundle security scan blocking malware/unsafe code, two-person approve/reject review,
  HttpOnly cookie login and CSRF rejection, Bearer compatibility, scrypt hashing and legacy
  PBKDF2 upgrade, encrypted TOTP secrets at rest and legacy plaintext upgrade, built-in demo
  app catalog/import roles, demo bundle scan results and two-admin approval/launch/download.
- Frontend: `npm run build` (`tsc --noEmit && vite build`) succeeded.
- Alembic: `upgrade head` applied to a fresh SQLite database (`e8cd85ea5813` → `7c2f9b1d4a10`
  → `9b4d2e6f8a11` → `c4a7e9d1b2f3` → `d5b8f0e2c3a4` → `d6c9a1f3e4b5` → `f7a1b3c5d6e8` → `a1b2c3d4e5f6`).
- CI on GitHub Actions: run 50747777529 on commit `1d66dae` passed all jobs (`backend`,
  `frontend`, `postgres`, `audit`). The `postgres` job applied the migration and passed the
  round-trip test against a PostgreSQL 16 service container.

### Phishing evaluation (measured)

Dataset: `simulation/datasets/phishing_urls.jsonl` — 26 URLs (12 benign, 14 phishing), threshold
risk ≥ 25.

| Metric | Value |
|--------|-------|
| True positives | 14 |
| False positives | 0 |
| False negatives | 0 |
| True negatives | 12 |
| Precision | 1.00 |
| Recall | 1.00 |
| False-positive rate | 0.00 |

Limitations: the dataset is small and curated by the project authors. Real phishing campaigns
are more varied; institutional validation is required before operational use.

### Live scenario run (measured on the development machine)

All 10 scenarios ran against a live backend: every scenario produced at least one flagged
event (risk ≥ 50). Flagged/incident highlights: suspicious login max risk 83.5 (incident),
phishing brand 90.2 (incident), domain impersonation 79.0 (incident), transaction drain 98.6
(incident), API burst 73.0 (incident), config change 80.0 (incident), endpoint malware 85.0
(incident), network exfiltration 90.0 (incident), correlated campaign 90.2 with one
correlation event (incident).

## Known defects and limitations

- The default in-memory rate limiter is per process; set `RATE_LIMIT_STORE=database` (Compose
  default) for a shared store. The database delete-count-insert sequence is not fully atomic, so
  a small overshoot is possible under simultaneous requests; use a gateway or Redis when strict
  limits are required.
- The console session is an HttpOnly, SameSite=Strict cookie and the CSRF token is a readable per-session cookie. XSS can still act inside an open page. Console and API must be on the same site; cross-site deployment needs `SameSite=None; Secure` and a reviewed CSRF design.
- Uploaded app scanning is static pattern matching, not a full antivirus engine or detonation sandbox. It can miss new obfuscation and can flag legitimate code. Two-person approval and manual review remain necessary.
- TOTP secrets are encrypted with a key derived from `JWT_SECRET`; rotating `JWT_SECRET` makes existing MFA enrolments unreadable until users enrol again.
- Audit hash chain is per database; concurrent high-volume writers could contend on the last
  hash row (single-process SQLite development is fine).
- Detection windows use the event timestamp, which is correct for replay but allows a sender to
  backdate events; production ingestion should use server receive time for windowing.
- SQLite writes may lock under heavy parallel load; PostgreSQL is recommended for multi-user use.
- `GET /api/v1/risk/rules` seeds missing rule weights on read (admin-configured values persist).
- Console pages for some modules share one generic module dashboard; no per-module chart
  customisation beyond the responsive table, summary cards, timeline and rule tables.
- The audit page has no date-range picker in the UI (the API supports `start` and `end`).
- Self-signup has no email verification; an inactive account waits for platform admin approval.
- Organization isolation is enforced in the API layer with `organization_id` on users, events
  and incidents and a shared database. Threat indicators remain platform-wide. A dedicated
  database per organization or PostgreSQL row-level security is not implemented.
- The body size guard checks the `Content-Length` header; production deployments should also put
  a reverse proxy or API gateway in front to enforce limits for chunked requests.

## Next implementation tasks

1. Run the CI workflow on GitHub and the PostgreSQL test with a real database; build and run the
   Docker Compose stack on a machine with Docker.
2. Run `scripts/pg_backup.sh` against a real PostgreSQL instance and record a restore drill.
3. Run `scripts/supply_chain_check.sh` after installing `pip-audit` and record the real results.
4. Add automated browser integration tests for the console (including the MFA enrolment screen).
5. Expand the phishing dataset with independently sourced, license-compatible samples.
6. Add configurable thresholds per tenant and change-management window integration.
7. Add signed release artefacts and attach the supply-chain reports to releases.
8. Add a scheduled export/push option with retry for SIEM delivery (opt-in, still outbound only).
9. Add email verification or invite links for sign-up and organization staff accounts.
10. Add PostgreSQL row-level security or a database per organization for large multi-tenant
    deployments, and per-organization threat indicators.
