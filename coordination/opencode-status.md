# opencode status

status: DONE
updated: 2026-12-21T07:10:00Z
branch: main
head: 1d66dae (feature commit; docs status update follows)
done:
- T1 completed by Buffy on main: `.github/workflows/ci.yml` (backend, frontend, PostgreSQL, non-blocking audit jobs)
- T2 completed by Buffy on main: `backend/tests/test_platform_postgres.py` and `docs/operations/CI_AND_DEPLOYMENT.md`
- T3 completed by Buffy on main: SIEM export package, `GET /api/v1/export/events`, tests and `docs/operations/EXPORT.md`
- T4 completed by Buffy on main: `scripts/pg_backup.sh`
- T5 completed by Buffy on main: `scripts/supply_chain_check.sh`
- Extra Buffy-lane work on main: mandatory MFA policy for privileged roles, shared database rate-limit store, console MFA enrolment screen
in_progress: none
not_started:
- none of T1-T5. See "Next implementation tasks" in `DEVELOPMENT_STATUS.md` for follow-up work.
files_changed:
- .github/workflows/ci.yml (new)
- backend/tests/test_platform_postgres.py (new)
- docs/operations/CI_AND_DEPLOYMENT.md (new)
- backend/app/services/export/ (new package: cef.py, jsonl.py, syslog.py, __init__.py)
- backend/app/api/routes/export.py (new)
- backend/tests/test_platform_export.py (new)
- backend/app/main.py (export router registration)
- scripts/pg_backup.sh (new)
- scripts/supply_chain_check.sh (new)
- backend/app/core/config.py, backend/app/core/security.py, backend/app/core/rate_limit.py
- backend/app/models/models.py, backend/app/models/__init__.py
- backend/app/api/deps.py, backend/app/api/routes/auth.py
- backend/migrations/versions/7c2f9b1d4a10_add_rate_limit_hits.py (new)
- backend/tests/test_security_policy.py (new)
- frontend/src/hooks/useAuth.tsx, frontend/src/pages/MfaEnrollment.tsx (new), frontend/src/App.tsx, frontend/src/types.ts, frontend/package-lock.json (new)
- README.md, DEVELOPMENT_STATUS.md, docs/api/API.md, docs/security/SECURITY_CONTROLS.md, docs/operations/OPERATIONS.md
- infrastructure/configuration/.env.example, docker-compose.yml
tests: backend pytest 45 passed, 1 skipped (PostgreSQL test needs TEST_POSTGRES_URL); frontend build passed; previous CI workflow run passed all 4 jobs (backend, frontend, postgres, audit)
extra_2026_12_21: self-signup with admin approval, bank/office organization application + approval/suspension, isolated organization portal, register rate limit, request body size cap, MFA production default includes org roles
known_issues: Docker, local PostgreSQL, pg_dump and pip-audit are not installed on the development machine; CI postgres job verified PostgreSQL migration and round-trip; Docker Compose stack and real pg_dump backup not run
integration_needed:
- none
next_commands:
- git pull origin main
- cd backend && python -m pytest -q
- cd frontend && npm run build
