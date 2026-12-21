# DEFAULT BANK — CI and Deployment Verification

This document explains the CI pipeline, the PostgreSQL verification path, the Docker Compose
stack, the PostgreSQL backup script and the supply-chain check.

## 1. CI workflow (`.github/workflows/ci.yml`)

The workflow runs on every push and pull request. Permissions are read-only (`contents: read`).
It has four jobs:

| Job | What it does |
|-----|--------------|
| `backend` | Python 3.12; installs `backend/requirements.txt`; runs `python -m pytest -q` in `backend/`; runs `alembic upgrade head` on a fresh SQLite database (`DATABASE_URL=sqlite:///./ci_check.db`); runs the phishing evaluation CLI. |
| `frontend` | Node 22; `npm ci` from `frontend/package-lock.json`; `npm run build` (`tsc --noEmit && vite build`). |
| `postgres` | PostgreSQL 16 service container; sets `TEST_POSTGRES_URL`; runs `alembic upgrade head` against PostgreSQL and the round-trip test `tests/test_platform_postgres.py`. |
| `audit` | Optional and non-blocking (`continue-on-error: true`): `pip-audit` on the backend and `npm audit --omit=dev` on the frontend. |

Local equivalents of the CI commands (run on the development machine, 2026-12-21):

```bash
cd backend && ../.venv/Scripts/python.exe -m pytest -q
# result: 41 passed, 1 skipped (the PostgreSQL test skips without TEST_POSTGRES_URL)

cd backend && DATABASE_URL=sqlite:///./ci_check.db ../.venv/Scripts/python.exe -m alembic upgrade head
# result: migration 7c2f9b1d4a10 applied to a fresh SQLite database

../.venv/Scripts/python.exe simulation/runner/evaluate_phishing.py
# result: evaluation completed on the 26-URL dataset

cd frontend && npm run build
# result: TypeScript check and Vite build succeeded
```

Status of the workflow itself: **verified on GitHub Actions**. Run 50747777529 on commit
`1d66dae` completed with all four jobs successful: `backend`, `frontend`, `postgres` and `audit`.
The `postgres` job started a PostgreSQL 16 service container, applied `alembic upgrade head` and
passed `tests/test_platform_postgres.py` (see the repository **Actions** tab). Locally the
PostgreSQL test is skipped without `TEST_POSTGRES_URL`.

## 2. PostgreSQL verification test

`backend/tests/test_platform_postgres.py` runs only when `TEST_POSTGRES_URL` is set. It:

1. Runs `python -m alembic upgrade head` with `DATABASE_URL=TEST_POSTGRES_URL`.
2. Checks the `alembic_version` row exists.
3. Inserts a `SecurityEvent`, reads it back, deletes it and checks it is gone.

Use a dedicated test database. The test writes and removes one synthetic event and migrates the
schema; do not point it at production.

```bash
export TEST_POSTGRES_URL="postgresql+psycopg://defaultbank:password@127.0.0.1:5432/default_bank_test"
cd backend
python -m pytest -q tests/test_platform_postgres.py
```

Without the variable the test is reported as skipped and the rest of the suite uses temporary
SQLite databases. The test passed in the CI `postgres` job (run 50747777529); it was not run
locally because PostgreSQL was not installed on the development machine.

## 3. Docker Compose stack

```bash
cp infrastructure/configuration/.env.example .env
# Set JWT_SECRET, SEED_ADMIN_PASSWORD, POSTGRES_PASSWORD and CORS_ORIGINS in .env
docker compose up --build -d
docker compose logs -f backend
docker compose ps
```

- PostgreSQL 16 stores data in the `defaultbank_pgdata` volume.
- The backend container runs `alembic upgrade head` before uvicorn starts and uses
  `RATE_LIMIT_STORE=database` by default and `MFA_REQUIRED_ROLES=admin,analyst` by default.
- Ports bind to `127.0.0.1` only: backend `:8000`, frontend `:5173`.
- Stop with `docker compose down` (keeps the volume) or `docker compose down -v` (deletes data).

**Not verified here:** Docker was not installed on the development machine, so the images were
not built and the Compose stack was not started. The PostgreSQL code path is covered by the
`postgres` CI job definition and the optional test above; it still needs a real run on a machine
with Docker before production use.

## 4. PostgreSQL backup script (`scripts/pg_backup.sh`)

Requirements: `pg_dump` on `PATH`, `DATABASE_URL` set to a PostgreSQL URL. Optional:
`BACKUP_DIR` (default `backend/backups`).

```bash
export DATABASE_URL="postgresql+psycopg://defaultbank:password@host:5432/default_bank"
scripts/pg_backup.sh
```

The script:

- Converts a SQLAlchemy URL (`postgresql+psycopg://...`) to a `pg_dump` URL.
- Writes `defaultbank-pg-<UTC timestamp>.dump` in custom format (`--no-owner --no-privileges`).
- Writes `<dump>.sha256` with the SHA-256 checksum.
- Writes `<dump>.meta` JSON with filename, format, time, size, checksum, masked database URL,
  `pg_dump` version and restore/verify command hints. Credentials are masked in the metadata.
- Exits with a clear message when `pg_dump` or `DATABASE_URL` is missing, or when the URL is not
  PostgreSQL.

Restore and verify:

```bash
sha256sum -c defaultbank-pg-<timestamp>.dump.sha256
pg_restore --clean --if-exists --no-owner --no-privileges \
  -d "postgresql://USER:PASSWORD@HOST:5432/DB" defaultbank-pg-<timestamp>.dump
```

**Not verified here:** `pg_dump` was not installed on the development machine. The error paths
and file/metadata output were tested with a stub `pg_dump` on a temporary `PATH`; a real dump
against PostgreSQL was not run.

## 5. Supply-chain check (`scripts/supply_chain_check.sh`)

```bash
python -m pip install pip-audit
scripts/supply_chain_check.sh
```

- Runs `pip-audit -r backend/requirements.txt --format json` and writes
  `backend/reports/dependency-audit.json` (also read by the INTEGRITY module).
- Runs `npm audit --omit=dev --json` in `frontend/` and writes
  `backend/reports/npm-audit.json`.
- Never invents results: if a tool or `frontend/package-lock.json` is missing, it prints how to
  fix it and exits non-zero. Findings also exit non-zero.
- Reports are in `backend/reports/`, which is git-ignored.

Local result (2026-12-21):

- `pip-audit` is not installed in the project virtual environment, so the Python audit was not
  run locally and the script exits non-zero with an install hint. The CI `audit` job runs both
  checks in a non-blocking way.
- `npm audit --omit=dev` ran locally. It first reported 2 advisories in `react-router-dom` 6.x
  (1 moderate, 1 high). `react-router-dom` was upgraded to 7.18.8 (major version), the frontend
  `npm run build` passed, and the rerun reported 0 vulnerabilities (0 info/low/moderate/high/
  critical).

## 6. Not verified in this environment

- Building or running the Docker images and the PostgreSQL Compose stack (Docker was not installed
  locally; PostgreSQL and the migration are covered by the successful CI `postgres` job).
- A real `pg_dump` backup and restore against PostgreSQL (the script was tested with a stub
  `pg_dump` for file, checksum, metadata and error paths).
- `pip-audit` results for the backend requirements (the tool is not installed locally; the CI
  `audit` job runs it in non-blocking mode).
- Runtime browser testing of react-router-dom 7.18.8 beyond the successful typecheck/build and
  loading the login page in the preview.
