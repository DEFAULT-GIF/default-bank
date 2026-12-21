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
  explanatory note. Use `pg_dump` in your platform backup job and record the DR test.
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
| 429 responses | Rate limit hit; tune `RATE_LIMIT_PER_MINUTE` / `AUTH_RATE_LIMIT_PER_MINUTE` or wait |
| Backup says failed on PostgreSQL | Expected: automatic backup supports SQLite only |
| Integrity check says file not found | Path must be relative to the watch root and exist |
| Alembic "Can't locate revision" | Run from `backend/` where `alembic.ini` lives; check `migrations/versions` |

Logs: uvicorn stdout/stderr; the application does not log secrets or request bodies.

## 11. Tests

```bash
scripts/test.sh                       # backend pytest suite
cd frontend && npm run build          # TypeScript check + production build
python simulation/runner/evaluate_phishing.py
python simulation/runner/run_scenario.py --scenario all   # needs running backend
```
