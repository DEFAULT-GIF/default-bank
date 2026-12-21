# Development Status

Last updated: 2026-12-21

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
| Security operations console (15 sections) | Complete | Real backend data, filters, search, pagination, drill-down, role-aware controls |
| Simulation scenarios (10) and runner CLI | Complete | `simulation/scenarios.json`, `simulation/runner/` |
| Phishing evaluation dataset and CLI | Complete | 26 labeled URLs |
| Alembic migrations | Complete | Initial schema, tested against a fresh SQLite database |
| Docker Compose and Dockerfiles | Written, not built | Docker was not installed on the development machine |
| Documentation | Complete | README, architecture, threat model, security controls, API, operations, playbook |

## Incomplete or not verified

- **Docker images / PostgreSQL runtime**: Dockerfiles and `docker-compose.yml` are written but were
  not built or run in this environment. The PostgreSQL code path uses SQLAlchemy with the same
  models and Alembic schema, but it was not executed here.
- **Dependency vulnerability audit**: `scripts/dependency_audit.sh` requires `pip-audit`, which is
  not installed in the project environment. No audit results are claimed; the INTEGRITY module
  reports "not run" until a report exists.
- **Latency, throughput and availability benchmarks**: not measured, so not reported.
- **Frontend/backend integration in an automated browser test**: the console build passes
  (`tsc --noEmit` and `vite build`) and was exercised manually through the preview; there is no
  Playwright/Cypress suite.
- **Email or chat notifications**: not implemented (no paid or external services are required).
- **Refresh tokens / token rotation**: current design uses short-lived access tokens plus
  server-side session records and revocation; no refresh token flow.

## Test results

Command: `cd backend && python -m pytest` (2026-12-21)

- **32 passed, 0 failed** (one environment deprecation warning from the HTTP test client).
- Coverage areas: auth, MFA lifecycle, lockout, session revocation, RBAC, password policy,
  event validation, identity/API/endpoint/transaction rules, risk rule weights, analyst feedback
  metrics, audit chain validity and tamper detection, audit export, integrity baseline/check and
  path-traversal protection, backup/restore test, incident workflow and four-eyes approval,
  indicator matching, all simulation scenarios, correlation event creation, Alembic migration.
- Frontend: `npm run build` (`tsc --noEmit && vite build`) succeeded.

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

- In-memory rate limiter is per process; multiple workers need a shared store.
- Access token is stored in `localStorage` in the console; an XSS bug would expose it.
- Audit hash chain is per database; concurrent high-volume writers could contend on the last
  hash row (single-process SQLite development is fine).
- Detection windows use the event timestamp, which is correct for replay but allows a sender to
  backdate events; production ingestion should use server receive time for windowing.
- SQLite writes may lock under heavy parallel load; PostgreSQL is recommended for multi-user use.
- `GET /api/v1/risk/rules` seeds missing rule weights on read (admin-configured values persist).
- Console pages for some modules share one generic module dashboard; no per-module chart
  customisation beyond the responsive table, summary cards, timeline and rule tables.
- The audit page has no date-range picker in the UI (the API supports `start` and `end`).

## Next implementation tasks

1. Build and run the Docker Compose stack with PostgreSQL; add a CI job for both databases.
2. Replace the in-memory limiter and session cache with a shared store for multi-instance use.
3. Add automated browser integration tests for the console.
4. Add SIEM/CEF or syslog export (outbound only, opt-in) for authorised environments.
5. Add a 2FA-required policy for admin and analyst roles.
6. Expand phishing dataset with independently sourced, license-compatible samples.
7. Add configurable thresholds per tenant and change-management window integration.
8. Add signed release artefacts and supply-chain checks (pip-audit, npm audit) to CI.
