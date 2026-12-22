# DEFAULT BANK

Defensive banking cybersecurity research platform.

DEFAULT BANK is an integrated, multi-layered security platform that helps financial
institutions detect suspicious activity, identify phishing threats, monitor application
integrity, analyse transaction anomalies and coordinate security incidents.

> **Scope and safety notice**
> - DEFAULT BANK is a **defensive research demonstration**. It is **not** certified for
>   production banking use.
> - It **never** connects to real financial systems, never executes real transactions and
>   never takes actions against real accounts, networks or devices.
> - It **never attacks back**. There is no offensive or retaliation code in this repository.
> - Every demonstration event is stored with an `is_synthetic` flag so synthetic demo data is
>   always separated from real platform telemetry.
> - Production use requires independent security assessment, institutional authorisation,
>   compliance review and operational approval.

If you or your organisation are a **victim of fraud right now**, read
[docs/security/INCIDENT_PLAYBOOK.md](docs/security/INCIDENT_PLAYBOOK.md) first. Contact your
bank and the police immediately. Do not pay the attackers and do not try to hack them back.

---

## Table of contents

- [What is implemented](#what-is-implemented)
- [Architecture](#architecture)
- [Detection rules](#detection-rules)
- [Quick start](#quick-start)
- [Docker Compose](#docker-compose)
- [Controlled security testing](#controlled-security-testing)
- [Tests and quality metrics](#tests-and-quality-metrics)
- [Repository structure](#repository-structure)
- [Security controls](#security-controls)
- [Known limitations](#known-limitations)
- [Documentation](#documentation)
- [License](#license)

---

## What is implemented

All twelve defensive modules are implemented as integrated backend services, exposed through
a versioned REST API and a role-aware React console.

| # | Module | Key capabilities |
|---|--------|------------------|
| A | **DEFAULT IDENTITY** | Login monitoring, TOTP MFA enrolment/verification, mandatory MFA policy for privileged roles, account lockout, device registration, session table with revocation, RBAC, audit trail |
| B | **DEFAULT PHISHING** | Offline URL analysis (no fetching), brand and lookalike detection, suspicious TLD/IP/obfuscation indicators, message classification, confidence explanations |
| C | **DEFAULT TRANSACTION** | Deterministic anomaly rules (amount, velocity, new beneficiary, off-hours, structuring, rapid drain), synthetic transaction simulation, explainable risk |
| D | **DEFAULT INTEGRITY** | SHA-256 file baselines inside a watch root, change detection, configuration change rules, dependency advisory reporting (no fabricated results) |
| E | **DEFAULT API** | API telemetry ingestion, auth-failure bursts, request floods, validation-failure bursts, probe-pattern detection, 5xx spike detection |
| F | **DEFAULT NETWORK** | Network telemetry ingestion, large outbound transfer detection, restricted ports, indicator matching, connection bursts, DNS anomalies |
| G | **DEFAULT ENDPOINT** | Endpoint telemetry ingestion, suspicious process metadata rules, unsigned binary detection, device posture, endpoint integrity |
| H | **DEFAULT INTELLIGENCE** | Threat indicator management, cross-module entity correlation (`INTL-CORR`), entity timelines, indicator matching for network rules, offline artifact inspector (`INTL-ART`), defensive attack-pattern replay |
| I | **DEFAULT RISK** | Central deterministic risk engine, configurable rule weights, factor-by-factor explanations, correlation, analyst feedback and false-positive metrics |
| J | **DEFAULT RESPONSE** | Automatic and manual incidents, classifications, severity, assignment, status tracking, evidence preservation, recommendations, four-eyes approval of response actions (simulated execution) |
| K | **DEFAULT AUDIT** | Hash-chained tamper-evident audit trail, search, chain verification, CSV/JSON export, outbound SIEM export in CEF and JSON Lines (admin/auditor, audited) |
| L | **DEFAULT RECOVERY** | SQLite backup creation with checksum, restore verification, DR test records, backup health, system health; PostgreSQL backup script `scripts/pg_backup.sh` |

Every module feeds one unified event pipeline and one risk engine.

### Accounts, sign-up and bank/office workspaces

- **Self-service sign-up**: the login page has a **Create account** form (`POST /api/v1/auth/register`). New accounts are created as inactive read-only viewers. A platform administrator must activate them before the first sign-in.
- **Bank/office registration**: the login page has a **Register bank / office** form (`POST /api/v1/auth/register-organization`). It creates a pending organization and a pending `org_admin` account. A platform administrator approves or rejects the application from **Administration → Organizations**.
- **Organization portal**: approved organizations get an isolated workspace. Roles are `org_admin`, `org_analyst` and `org_viewer`. Organization accounts can only call `/api/v1/org/*` routes and only see their own organization's events, incidents and users. All platform routes return `403` for them, and platform accounts cannot use the organization portal.
- **Bank apps**: an organization administrator can add up to 20 apps under **Bank apps → Manage apps**. Each app can be an external public HTTPS link, or the bank can upload its **entire static web app as a ZIP** (max 5 MB, max 300 files, `index.html` at the top level). Uploaded bundles are checked for unsafe paths, links, file types and size, then scanned with static rules for malware signatures, crypto-mining code, dynamic code execution and external form actions; high-risk findings reject the upload. Every new or replaced bundle starts as **pending review** and a second organization administrator must approve it before members can open or download it. Members open an app inside the portal in a sandboxed frame from a signed, short-lived launch link. The frame cannot read the console session or data, and only static files are accepted (no server code). Build uploaded apps with relative asset paths (for example Vite `base: './'`), because a signed launch link puts the app under `/api/v1/portal-apps/<token>/`. Administrators can download the bundle as a ZIP named after the bank and app (for example `alpha-bank-mobile-app.zip`) with a checksum manifest. The platform never fetches external app URLs. The manage page also offers three built-in demo apps: **Demo Mobile Banking**, **Demo Transfer Desk** and **Demo Spending Insights**. Each is clearly marked **Demo · No real money** and uses fake data only. Importing a demo builds a ZIP in memory and passes through the same validation, security scan and two-admin approval flow as a normal upload. Every add, change, upload, download and removal is audited.
- **Approval and suspension**: approving an organization activates waiting organization administrators. Suspending or rejecting an organization disables all its users and revokes their sessions immediately. Every action is audited.
- **Abuse protection**: in addition to the shared rate limiter and account lockout, sign-up endpoints have a stricter per-IP limit (`REGISTER_RATE_LIMIT_PER_MINUTE`, default 5/min), request bodies are capped (`MAX_REQUEST_BYTES`, default 65536), chunked request bodies are rejected, and registration can be closed with `REGISTRATION_ENABLED=0`.
- **Sign-in hardening**: passwords use memory-hard scrypt and old PBKDF2 hashes upgrade on the next login; TOTP codes are single-use (a reused code is rejected); TOTP secrets are encrypted at rest with AES-256-GCM. The browser console uses an HttpOnly, SameSite=Strict session cookie (not readable by page scripts) plus a per-session CSRF header on state-changing requests; `localStorage` holds no token. With `DB_ENV=production`, startup is refused when `JWT_SECRET` is weak/default or `SEED_ADMIN_PASSWORD` is still the default.
- **Defensive reverse engineering**: the **Artifact inspector** reads suspicious text, messages, scripts and small files offline without executing them or using the network; only hashes and indicators are stored. **Administration → Attack-pattern replay** replays synthetic scenarios mapped to known attacker techniques and reports any expected detection rule that did not fire. See [docs/security/DEFENSIVE_REVERSE_ENGINEERING.md](docs/security/DEFENSIVE_REVERSE_ENGINEERING.md).
- **Security program controls**: production startup now refuses SQLite, weak secrets, missing admin MFA policy and non-HTTPS app origins. Admin security routes cover access review (`GET /api/v1/admin/security/access-review`), an emergency session kill switch (`POST /api/v1/admin/security/emergency/revoke-sessions`), new-device login alerts and honeytoken/canary trips. `APPS_PUBLIC_ORIGIN` supports a separate cookieless app host. CI adds CodeQL, Gitleaks, Bandit, blocking dependency audits, SBOMs and Trivy. See [docs/security/SECURITY_PROGRAM.md](docs/security/SECURITY_PROGRAM.md), [docs/operations/EDGE_PROTECTION.md](docs/operations/EDGE_PROTECTION.md), [docs/operations/BACKUP_RESTORE_DRILL.md](docs/operations/BACKUP_RESTORE_DRILL.md), [docs/operations/RELEASE_AND_SUPPLY_CHAIN.md](docs/operations/RELEASE_AND_SUPPLY_CHAIN.md) and [docs/security/DATABASE_ISOLATION.md](docs/security/DATABASE_ISOLATION.md). Passkeys, external WAF/DDoS, KMS, SIEM, pen test, bug bounty and training still need outside providers or people.

## Architecture

```
DATA SOURCES (API telemetry, identity, transactions, integrity checks, simulation)
        |
EVENT INGESTION            POST /api/v1/events/ingest, module endpoints
        |
VALIDATION AND NORMALISATION   Pydantic schema, module/category registry, size limits
        |
EVENT STORAGE              security_events (SQLite or PostgreSQL via SQLAlchemy)
        |
DETECTION ENGINE           deterministic rules (app/detection/rules.py)
        |
EVENT CORRELATION          cross-module correlation per entity (INTELLIGENCE)
        |
RISK ENGINE                weighted probabilistic OR, explanations (RISK)
        |
INCIDENT MANAGEMENT        auto-open, update, evidence, recommendations (RESPONSE)
        |
SECURITY OPERATIONS CONSOLE    React + TypeScript dashboard (15 sections)
```

More detail: [docs/architecture/ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) and
[docs/architecture/THREAT_MODEL.md](docs/architecture/THREAT_MODEL.md).

## Detection rules

36 deterministic rules plus the correlation rule `INTL-CORR`:

- Identity: `ID-001` failed login burst, `ID-002` suspicious login location, `ID-003` new device login, `ID-004` MFA disabled, `ID-005` privilege escalation, `ID-006` unusual device registration.
- Phishing: `PH-001` brand impersonation, `PH-002` lookalike domain, `PH-003` suspicious TLD, `PH-004` IP literal host, `PH-005` obfuscated URL, `PH-006` credential keywords on untrusted domain, `PH-007` social-engineering message.
- Transaction: `TX-001` high value, `TX-002` velocity, `TX-003` new beneficiary high value, `TX-004` unusual hour, `TX-005` structuring, `TX-006` rapid account drain (total outflow above 10 lakh within 5 minutes).
- Integrity: `IN-001` sensitive config change, `IN-002` file integrity mismatch, `IN-003` vulnerable dependency.
- API security: `AP-001` auth failure burst, `AP-002` request flood, `AP-003` input validation burst, `AP-004` probe/injection pattern, `AP-005` server error spike.
- Network: `NW-001` large outbound transfer, `NW-002` suspicious destination port, `NW-003` known malicious indicator, `NW-004` connection burst, `NW-005` DNS anomaly.
- Endpoint: `EP-001` suspicious process metadata, `EP-002` unsigned binary, `EP-003` low endpoint posture, `EP-004` endpoint integrity violation.
- Intelligence: `INTL-CORR` cross-module correlation for one entity within the correlation window.

Risk scoring: each hit has a base score and confidence. A configurable weight (0–3) scales
the score. Multiple hits combine with a probabilistic OR:
`score = 100 * (1 - Π(1 - s_i / 100))`. Levels: low < 25, medium < 50, high < 75, critical ≥ 75.
An event with score ≥ 70 opens (or joins) an incident.

## Quick start

Requirements: Python 3.12, Node.js 22+ (or 20.19+).

### 1. Backend

```bash
python -m venv .venv
# Windows: .venv\Scripts\python.exe   Linux/macOS: .venv/bin/python
python -m pip install -r backend/requirements.txt

cd backend
python -m alembic upgrade head        # apply database migrations (optional on SQLite dev)
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- API: http://127.0.0.1:8000
- Interactive API docs: http://127.0.0.1:8000/api/docs
- Health: http://127.0.0.1:8000/health

The first start creates an administrator from `SEED_ADMIN_EMAIL` and `SEED_ADMIN_PASSWORD`.
Default development values are `admin@defaultbank.local` / `ChangeMe!DefaultBank1`.
**Change them before any shared use.** When `DB_ENV=production`, the `admin` and `analyst` roles
must enrol TOTP MFA on first login (configure with `MFA_REQUIRED_ROLES`). All configuration
variables are listed in
[infrastructure/configuration/.env.example](infrastructure/configuration/.env.example).

Local development uses SQLite (`backend/default_bank.db`). Set `DATABASE_URL` to a PostgreSQL
URL such as `postgresql+psycopg://defaultbank:password@localhost:5432/default_bank` for
PostgreSQL.

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173 and sign in. The console reads `VITE_API_URL` (default
`http://127.0.0.1:8000/api/v1`).

### 3. Run the scenario runner

```bash
python simulation/runner/run_scenario.py --list
python simulation/runner/run_scenario.py --scenario all --entity demo-1
```

Scenarios can also be started from **Administration → Controlled security testing**.

### 4. Evaluate the phishing analyzer

```bash
python simulation/runner/evaluate_phishing.py
```

## Docker Compose

Docker Compose runs PostgreSQL, the backend and the frontend as separate services.
Create a `.env` file first (see `.env.example`), then:

```bash
docker compose up --build
```

`JWT_SECRET` and `SEED_ADMIN_PASSWORD` are required by the compose file. The backend container
runs `alembic upgrade head` before starting uvicorn. Ports bind to `127.0.0.1` only.

## Controlled security testing

`simulation/scenarios.json` defines ten synthetic scenarios:

| Scenario | Module | Demonstrates |
|----------|--------|--------------|
| `suspicious_login` | identity | high-risk country change + new device |
| `unusual_device_registration` | identity | MFA disabled + unknown device registrations |
| `phishing_brand` | phishing | brand impersonation URL |
| `domain_impersonation` | phishing | lookalike domain |
| `transaction_drain` | transaction | 10 lakh+ drained to a new beneficiary within 5 minutes |
| `api_burst` | api_security | auth failure burst, request flood, probe paths |
| `config_change` | integrity | unauthorized sensitive config change, file hash mismatch |
| `endpoint_malware` | endpoint | credential-theft tool metadata, unsigned binary, weak posture |
| `network_exfil` | network | large outbound flow to a restricted port |
| `correlated_campaign` | intelligence | one entity across identity, phishing and transaction modules |

All scenario events are stored with `is_synthetic = true`. Real platform activity (sign-ins,
role changes, MFA changes, integrity checks) is stored with `is_synthetic = false`.

Testing must happen only against owned or explicitly authorised systems. This project
contains no code for credential theft, phishing delivery, exploitation, malware or attacks
against real institutions.

## Tests and quality metrics

```bash
cd backend
python -m pytest
```

The suite covers authentication, MFA, lockout, RBAC, event validation, detection rules, risk
weighting, feedback metrics, correlation, incident workflow and four-eyes approval, audit chain
verification and tamper detection, integrity baselines and path-traversal protection, backup
and restore tests, phishing analysis, simulation scenarios and Alembic migrations.

Current status on the development machine (2026-12-22): **71 tests passed, 1 skipped** (the skipped
PostgreSQL test needs `TEST_POSTGRES_URL`; see
[docs/operations/CI_AND_DEPLOYMENT.md](docs/operations/CI_AND_DEPLOYMENT.md)).

Offline phishing evaluation on the curated dataset (`simulation/datasets/phishing_urls.jsonl`,
26 labeled URLs, flagged at risk ≥ 25): **precision 1.0, recall 1.0, false-positive rate 0.0**
(TP 14, FP 0, FN 0, TN 12). This is a small curated dataset, not a production benchmark; see
[DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for the limitations.

GitHub Actions CI (`ci.yml`) passed all four jobs (`backend`, `frontend`, `postgres`, `audit`)
on run 50750243445 for commit `3277e00`. The `postgres` job applies the Alembic migration and
runs the round-trip test against PostgreSQL 16.

Processing latency, throughput and availability benchmarks have **not** been measured and are
not claimed.

## Repository structure

```
backend/
  app/
    core/          configuration, database, security (hashing, tokens, TOTP), rate limit
    api/           dependencies (RBAC) and route modules
    models/        SQLAlchemy models
    schemas/       Pydantic validation schemas
    events/        constants, ingestion pipeline
    detection/     rule engine and deterministic rules
    services/      summary aggregation, simulation loader, outbound SIEM export (CEF/JSONL/syslog)
    modules/       identity, phishing, transaction, integrity, api_security, network,
                   endpoint, intelligence, risk, response, audit, recovery
  migrations/      Alembic environment and initial schema
  tests/           pytest suite
frontend/
  src/             React + TypeScript console (pages, components, hooks, services, types)
simulation/
  scenarios.json   synthetic scenario definitions
  datasets/        labeled phishing URL dataset
  runner/          scenario runner and phishing evaluation CLI
infrastructure/
  docker/          backend and frontend Dockerfiles, nginx config
  configuration/   .env.example
docs/
  architecture/    architecture and threat model
  security/        security controls and incident playbook
  operations/      operations runbook, CI and deployment verification, SIEM export
  api/             API reference
.github/workflows/ GitHub Actions CI (backend, frontend, PostgreSQL, non-blocking audit)
scripts/           helper scripts (tests, dev servers, dependency audit, supply-chain check, PostgreSQL backup)
```

## Security controls

- Memory-hard scrypt password hashing (N=32768, r=8, p=1, 16-byte salt) with a password policy; old PBKDF2-SHA256 hashes still verify and upgrade to scrypt at the next successful login.
- HS256 signed access tokens with session records, expiry, revocation and per-user token versioning. Browser sessions use an HttpOnly, SameSite=Strict, Secure-in-production cookie; state-changing cookie requests require a per-session `X-CSRF-Token` header. API clients can still use `Authorization: Bearer`.
- TOTP-based MFA (RFC 6238) with enrolment, enable and disable flows; MFA secrets are encrypted at rest with AES-256-GCM (key derived from `JWT_SECRET`); MFA changes create identity events.
- Bank app publishing gate: static malware/code scanning (blocks EICAR, crypto-mining names, `eval`/`new Function`, external or script form actions; warns on browser storage, frame escape attempts, network APIs, credential inputs, external resources, embedded frames and obfuscated payloads) and two-person approval by a different organization administrator before launch or download.
- Mandatory MFA policy: roles in `MFA_REQUIRED_ROLES` (default `admin,analyst,org_admin,org_analyst` when `DB_ENV=production`) get only a restricted session after password login until they enrol TOTP; MFA cannot be disabled for those roles.
- Safe sign-up: new self-registered accounts are inactive viewers until a platform administrator activates them; registration has its own per-IP limit and can be disabled.
- Organization isolation: bank and office accounts belong to one organization, cannot use platform routes, and portal queries are scoped by `organization_id`. Suspending an organization deactivates its users and revokes sessions.
- Request-abuse guards: all `/api/*` traffic is rate limited per IP (stricter for `/auth/*` and `/auth/register*`), request bodies over `MAX_REQUEST_BYTES` (default 64 KiB) return `413`, and the rate store can be shared through the database.
- Account lockout after repeated failed logins; failed attempts are recorded.
- Role-based access control: `admin`, `analyst`, `auditor`, `viewer`; enforced server-side on every route.
- Four-eyes approval for consequential response actions; requester cannot approve their own action; execution is simulated only.
- Strict request validation (Pydantic), metadata size limits, entity ID character allow-list.
- Sliding-window rate limiting (stricter for `/auth/*`) with an optional shared database store (`RATE_LIMIT_STORE=database`), secure HTTP headers, CORS allow-list.
- Outbound SIEM export (CEF / JSON Lines) restricted to admin and auditor; every export is audited; UDP syslog forwarding is opt-in and off by default.
- Tamper-evident audit trail with SHA-256 hash chaining plus verification and export.
- Integrity watcher restricted to a configured watch root with path-traversal protection.
- Secrets come from environment variables only; nothing secret is shipped to the frontend or written to logs.

See [docs/security/SECURITY_CONTROLS.md](docs/security/SECURITY_CONTROLS.md) and
[SECURITY.md](SECURITY.md).

## Known limitations

- Research demonstration only; no independent security audit, penetration test or compliance certification.
- Automatic backups cover the SQLite development database. PostgreSQL deployments need their own `pg_dump` process.
- The default rate limiter is in-process. Set `RATE_LIMIT_STORE=database` (Compose default) to share limits across instances; sessions are already stored in the database.
- Browser sessions rely on same-site cookies (`SameSite=Strict`). The console and API must share a site (for example subdomains of one bank domain). A cross-site deployment needs `SameSite=None; Secure` with a reviewed CSRF design.
- Uploaded app scanning is a static pattern check, not a full antivirus engine or sandbox detonation. It can miss new obfuscation and can flag legitimate code; two-person review is still required.
- MFA secrets are encrypted with a key derived from `JWT_SECRET`. Rotating `JWT_SECRET` makes existing TOTP enrolments unreadable until users enrol again.
- Supply-chain checks (`scripts/supply_chain_check.sh`) require `pip-audit` and were not run in this environment; the CI `audit` job is non-blocking.
- The phishing dataset is small and curated; production precision and recall must be validated on institutional data.
- Docker images were defined but not built in this environment (Docker was not installed on the development machine).
- PostgreSQL and Docker paths are prepared (CI `postgres` job, `tests/test_platform_postgres.py`, `scripts/pg_backup.sh`) but were not run here because Docker and PostgreSQL were not installed.
- Response actions are recorded and marked executed as a simulation; no external system is contacted.
- Sign-up has no email verification; accounts stay inactive until a platform administrator approves them. Organization approval is also manual.
- Organization isolation uses `organization_id` scoping in the API layer and a shared database. Threat indicators are platform-wide, not per organization. A dedicated database per organization or row-level security is not implemented.
- The request body limit checks the `Content-Length` header; put a reverse proxy or API gateway in front of production deployments to enforce limits for chunked or header-less requests.
- UDP syslog forwarding has no delivery guarantee and no TLS; use a local relay when reliability or encryption is required.

Full list in [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

## Documentation

- [Architecture](docs/architecture/ARCHITECTURE.md)
- [Threat model](docs/architecture/THREAT_MODEL.md)
- [Security controls](docs/security/SECURITY_CONTROLS.md)
- [Incident playbook (victim and defender guidance)](docs/security/INCIDENT_PLAYBOOK.md)
- [API reference](docs/api/API.md)
- [Operations runbook](docs/operations/OPERATIONS.md)
- [CI and deployment verification](docs/operations/CI_AND_DEPLOYMENT.md)
- [Outbound SIEM export](docs/operations/EXPORT.md)
- [Development status](DEVELOPMENT_STATUS.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT — see [LICENSE](LICENSE).
