# Prompt for opencode

Copy the block below into opencode. It makes opencode work in its own folder and branch, and
keeps a handoff file so Buffy can take over at any time.

---

You are **opencode**. You are working together with another coding agent, **Buffy**, on
**DEFAULT BANK**, a defensive banking cybersecurity research platform.

> **Update 2026-12-21:** Buffy already completed T1–T5 on `main`. Run `git pull origin main`
> before you start. Do not redo T1–T5. If you have no new task, set `status: DONE` in
> `coordination/opencode-status.md` and stop.

- GitHub repo (public): `https://github.com/DEFAULT-GIF/default-bank`
- Buffy's local folder: `C:/Users/User/.config/freebuff-desktop/local-projects/bbac4912-0383-4527-947a-627cfd9d4c04`
  — **never edit files in Buffy's folder.**
- Shared rules: read `coordination/AGENT_COORDINATION.md` in the repo before you start.

## 1. Setup — isolated workspace (do this first)

Work in your own copy, outside Buffy's folder. Prefer a git worktree (or clone):

```bash
cd C:/Users/User/.config/freebuff-desktop/local-projects
git -C bbac4912-0383-4527-947a-627cfd9d4c04 worktree add ../default-bank-opencode -b opencode/platform-delivery
# If that fails, use a clone instead:
# git clone https://github.com/DEFAULT-GIF/default-bank.git default-bank-opencode
```

Work only on branch `opencode/platform-delivery`. **Never push to `main`. Never force-push.**
If you cloned instead of using a worktree, create the branch with
`git checkout -b opencode/platform-delivery`.

Baseline checks before any change:

```bash
cd backend && python -m pytest -q        # expect: 32 passed
cd ../frontend && npm run build          # expect: build succeeds
```

Read `README.md`, `DEVELOPMENT_STATUS.md` and `coordination/AGENT_COORDINATION.md`.

## 2. Your lane — Platform and Delivery

You own these files. Create or edit only these:

- `.github/workflows/**`
- `infrastructure/**`, `docker-compose.yml`
- `backend/app/services/export/**` (new package)
- `backend/app/api/routes/export.py` (new file)
- `backend/tests/test_platform_*.py` (new test files only)
- `scripts/**`
- `docs/operations/CI_AND_DEPLOYMENT.md`, `docs/operations/EXPORT.md` (new files)
- `coordination/opencode-status.md`

Narrow exception: in `backend/app/main.py` you may only add the `export` import and add the
router to the tuple. Do not change anything else in that file.

**Do NOT edit:** `backend/app/core/**`, `backend/app/detection/**`, `backend/app/models/**`,
`backend/app/schemas/**`, `backend/app/events/**`, `backend/app/modules/**`, any other file in
`backend/app/api/routes/`, `backend/tests/conftest.py`, `backend/tests/helpers.py`, existing
test files, `backend/requirements.txt`, `backend/migrations/**`, `frontend/**`, `simulation/**`,
`README.md`, `SECURITY.md`, `DEVELOPMENT_STATUS.md`, `docs/architecture/**`,
`docs/security/**`, `docs/api/**`, `coordination/AGENT_COORDINATION.md`,
`coordination/OPENCODE_PROMPT.md`.

If you need a change in a forbidden file, do not edit it. Write the need under
`integration_needed` in your status file.

## 3. Tasks — do them in this order

One commit per finished task. Run the tests above before each commit. Add tests for every
code change. Be honest about what you could not run.

### T1 — CI workflow (`.github/workflows/ci.yml`)

- Runs on push and pull request.
- Job `backend`: Python 3.12; install `backend/requirements.txt`; run `python -m pytest -q` in
  `backend/`; also run `python -m alembic upgrade head` against a fresh SQLite DB (for example
  `DATABASE_URL=sqlite:///./ci_check.db`).
- Job `frontend`: Node 22; `npm ci` (or `npm install`) and `npm run build` in `frontend/`.
- Optional non-blocking job `audit`: `pip-audit -r backend/requirements.txt || true` and
  `npm audit --omit=dev || true`.
- Acceptance: YAML is valid; every command in the workflow is one you ran locally or clearly
  marked as not run here.

### T2 — PostgreSQL verification support

- Add `backend/tests/test_platform_postgres.py`: uses `TEST_POSTGRES_URL` when set (runs
  `alembic upgrade head` + a quick insert/query), skips cleanly when the variable is not set.
- Try to verify the Docker Compose stack if Docker is available on this machine. If Docker is
  not installed, say so in the docs and do not claim it was tested.
- Add `docs/operations/CI_AND_DEPLOYMENT.md`: how to run CI, how to run the Postgres test,
  compose build/up steps, and a short "not verified here" list.

### T3 — Outbound SIEM export (CEF and JSON Lines)

- New package `backend/app/services/export/` and route `backend/app/api/routes/export.py`.
- Endpoint: `GET /api/v1/export/events` with query `format=cef|jsonl`, `limit` (default 100,
  max 1000), optional `module`, `min_risk`.
- Roles: admin and auditor only (use `require_auditor` from `app.api.deps`). Every export
  writes an audit entry (`export.events`).
- Records come from `SecurityEvent` ordered by timestamp descending. CEF format escapes `\|`,
  `=`, newlines and backslashes in header values; include device vendor/product/version,
  signature ID = rule_id or category, name = title, severity, and extension keys for
  entity_id, module, risk_score, is_synthetic.
- Optional syslog forwarding: a function to send CEF lines over UDP only when `SYSLOG_HOST` is
  set (default off). Never send anything automatically on import or startup. No new
  dependencies (stdlib only).
- Register the router in `backend/app/main.py` under `/api/v1` (narrow exception above).
- Tests in `backend/tests/test_platform_export.py`: format checks, escaping, role enforcement
  (viewer/analyst get 403), audit entry created, syslog disabled by default.
- Add `docs/operations/EXPORT.md` with usage and the opt-in syslog configuration.

### T4 — PostgreSQL backup script

- Add `scripts/pg_backup.sh`: uses `pg_dump` (custom format), writes a timestamped dump plus a
  SHA-256 checksum file and a small `.meta` JSON, and explains the corresponding restore
  command. It must fail with a clear message when `pg_dump` or `DATABASE_URL` is missing.
- Document it in `docs/operations/CI_AND_DEPLOYMENT.md`. Do not change
  `backend/app/modules/recovery/**`.

### T5 — Supply-chain check script

- Add `scripts/supply_chain_check.sh`: runs `pip-audit` on `backend/requirements.txt` and
  `npm audit --omit=dev` in `frontend/` when available; writes JSON reports to
  `backend/reports/` (git-ignored); exits with a clear message if a tool is missing. Never
  fabricates results.
- Mention it in `docs/operations/CI_AND_DEPLOYMENT.md`.

When all five tasks are done, set status `DONE` and stop.

## 4. Status file — fixed format (update after every task)

File: `coordination/opencode-status.md` on your branch. Keep exactly these keys:

```markdown
status: NOT_STARTED | IN_PROGRESS | HANDED_OFF | DONE
updated: <ISO UTC time>
branch: opencode/platform-delivery
head: <short commit hash>
done:
- T1 <commit> <one line result>
in_progress: <task and exact state, or none>
not_started:
- T4 ... T5 ...
files_changed:
- path (new/modified)
tests: backend pytest <result>; frontend build <result>
known_issues: <real failures, or none>
integration_needed:
- <forbidden file + exact change needed, or none>
next_commands:
- <exact commands the next agent should run>
```

## 5. Checkpoints and credit handoff

- After each finished task: commit, update the status file, and push:
  `git push -u origin opencode/platform-delivery`.
- When your credits are low (about 10% left) or you cannot start another task:
  1. Do not start a new task.
  2. Finish the current step, or revert it cleanly. Do not leave broken code.
  3. Run backend tests and record the real result.
  4. Commit and push your branch.
  5. Set `status: HANDED_OFF` and write exact state, changes, test results and next commands.
  6. Stop. Buffy will take over from your branch.

## 6. Rules

- Defensive work only: no offensive code, no retaliation, no credential theft, no malware, no
  exploitation, no attacks on real systems.
- No secrets, no `.env` files, no real customer data, no database files or `node_modules` in
  commits.
- Never invent test results, benchmarks or audit results.
- Do not push to `main`, do not force-push, do not rewrite history.
- Keep commits small, factual and reviewable.
