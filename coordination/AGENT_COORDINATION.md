# Agent Coordination — Buffy and opencode

> **Current state (2026-12-21):** Buffy completed T1–T5 on `main` (see
> `coordination/opencode-status.md`). opencode must start from an up-to-date `main`
> (`git pull origin main`) and must not redo T1–T5. If no new task is assigned, stop with
> `status: DONE`. Follow-up tasks are listed in `DEVELOPMENT_STATUS.md`.

This file defines how two coding agents work on DEFAULT BANK at the same time without
colliding, and how work is handed over when one agent stops.

## 1. Ground rules

- **One folder per agent.** Buffy works in the main local project folder. opencode works in its
  own worktree or clone (see `OPENCODE_PROMPT.md`) and never edits files in Buffy's folder.
- **One branch per agent.** `main` is Buffy's integration branch. opencode works only on
  `opencode/platform-delivery` and never pushes to `main` and never force-pushes.
- **Disjoint file ownership.** Each agent edits only its lane (section 2 and 3). If opencode
  needs a change in a Buffy-lane file, it does not edit it. It records the need under
  `integration_needed` in its status file.
- **Fixed handoff file.** opencode updates `coordination/opencode-status.md` on its own branch
  after every finished task, at every checkpoint and at handoff.
- **Defensive only.** No offensive code, no secrets, no real customer data, no fabricated test
  or benchmark results. Do not commit `.env`, database files, backups or `node_modules`.

## 2. opencode lane — Platform and Delivery

Allowed to create or edit:

- `.github/workflows/**`
- `infrastructure/**`, `docker-compose.yml`
- `backend/app/services/export/**` (new package)
- `backend/app/api/routes/export.py` (new file)
- `backend/tests/test_platform_*.py` (new files only)
- `scripts/**`
- `docs/operations/CI_AND_DEPLOYMENT.md`, `docs/operations/EXPORT.md` (new files)
- `coordination/opencode-status.md`

Narrow shared-file exception: `backend/app/main.py` — only to import `export` and add it to the
router tuple. No other edits in that file.

Must NOT edit: `backend/app/core/**`, `backend/app/detection/**`, `backend/app/models/**`,
`backend/app/schemas/**`, `backend/app/events/**`, `backend/app/modules/**`, other
`backend/app/api/routes/*.py`, `backend/app/main.py` (except the exception above),
`backend/tests/conftest.py`, `backend/tests/helpers.py`, existing test files,
`backend/requirements.txt`, `backend/migrations/**`, `frontend/**`, `simulation/**`,
`README.md`, `SECURITY.md`, `DEVELOPMENT_STATUS.md`, `docs/architecture/**`,
`docs/security/**`, `docs/api/**`, `coordination/AGENT_COORDINATION.md`,
`coordination/OPENCODE_PROMPT.md`.

## 3. Buffy lane — Security and Console

Buffy may edit while opencode is active:

- All existing backend application code and existing routes, models, rules and tests
- `frontend/**`
- `simulation/**`
- `README.md`, `DEVELOPMENT_STATUS.md`, `docs/architecture/**`, `docs/security/**`,
  `docs/api/**`
- Integration of opencode's branch into `main`

Buffy does not edit opencode's lane files while the opencode branch is open.

## 4. Checkpoint protocol (opencode)

After each finished task, and at least every ~15 minutes of work:

1. Run checks: backend `pytest -q`, frontend `npm run build` if the change can affect it.
2. Commit the task on `opencode/platform-delivery`.
3. Update `coordination/opencode-status.md` (template in that file).
4. `git push -u origin opencode/platform-delivery`.

## 5. Handoff protocol

### opencode stops (credits low, or work finished)

1. If credits are low, do not start a new task.
2. Finish or cleanly revert the current step. Leave no broken code.
3. Run backend tests (`pytest -q`) and record the real result.
4. Commit, push `opencode/platform-delivery`.
5. Set `status: HANDED_OFF` in `coordination/opencode-status.md` with:
   - tasks done and their commit hashes,
   - exact state of any task in progress,
   - tasks not started,
   - files changed or added,
   - real test results and any failures,
   - `integration_needed` items,
   - `next_commands` for the next agent.
6. Stop.

### Buffy takes over

Triggered by the user, for example: "Take over from opencode."

1. `git fetch origin opencode/platform-delivery`
2. Read the status:
   `git show origin/opencode/platform-delivery:coordination/opencode-status.md`
3. Review the changes:
   `git log --oneline main..origin/opencode/platform-delivery`
   `git diff --stat main...origin/opencode/platform-delivery`
4. Verify in an isolated copy or by merging carefully into `main`:
   run `cd backend && pytest -q` and `cd frontend && npm run build`.
5. Integrate commits (merge or cherry-pick) into `main`, resolve the narrow `main.py` change if
   needed, update `DEVELOPMENT_STATUS.md`, and push `main`.
6. Continue with the `not_started` tasks using the checks in `next_commands`.

Buffy may take over at any time, not only after `HANDED_OFF`, because opencode checkpoints
after every task.

## 6. Handy commands

```bash
# Buffy: inspect opencode's status and work
git fetch origin opencode/platform-delivery
git show origin/opencode/platform-delivery:coordination/opencode-status.md
git log --oneline main..origin/opencode/platform-delivery
git diff --stat main...origin/opencode/platform-delivery
```

```bash
# opencode: create an isolated worktree next to the main folder (preferred)
cd C:/Users/User/.config/freebuff-desktop/local-projects
git worktree add default-bank-opencode -b opencode/platform-delivery
# alternative: isolated clone
git clone https://github.com/DEFAULT-GIF/default-bank.git default-bank-opencode
```
