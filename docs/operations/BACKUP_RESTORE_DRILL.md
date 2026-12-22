# Backup and Restore Drills

Targets (adjust to the bank's policy): **RPO 24 hours, RTO 4 hours**. Daily backup, weekly
restore test, yearly full DR exercise with a recorded `dr_tests` entry.

## SQLite (development and demo)

In-app: **Recovery readiness → Create backup → Restore test**, or API
`POST /api/v1/recovery/backups` then
`POST /api/v1/recovery/backups/{id}/restore-test`.

Command-line drill:
```bash
.venv/Scripts/python.exe scripts/restore_drill.py --source backend/default_bank.db
```
The script creates a consistent backup in a temp folder, computes SHA-256, runs
`PRAGMA integrity_check`, checks required tables and counts `users`, `audit_logs` and
`organization_apps`, then deletes the temp copy. Exit code 0 means pass. It was run locally
on the development database and passed; the source database was not modified.

## PostgreSQL (production)

1. Back up:
   ```bash
   export DATABASE_URL="postgresql+psycopg://USER:PASSWORD@HOST:5432/default_bank"
   scripts/pg_backup.sh
   ```
   This writes a custom-format dump, `.sha256` and `.meta` JSON to `BACKUP_DIR`.
2. Verify the checksum: `sha256sum -c <dump>.sha256`.
3. Restore into a **temporary database** (never over production during a drill):
   ```bash
   createdb default_bank_restore_check
   pg_restore --clean --if-exists --no-owner --no-privileges \
     -d "postgresql://USER:PASSWORD@HOST:5432/default_bank_restore_check" <dump>
   psql "postgresql://USER:PASSWORD@HOST:5432/default_bank_restore_check" \
     -c "SELECT count(*) FROM users; SELECT count(*) FROM audit_logs; SELECT version_num FROM alembic_version;"
   dropdb default_bank_restore_check
   ```
4. Record the drill: `POST /api/v1/recovery/dr-tests` with test name, result, RTO minutes
   and notes (admin only), or use the Recovery page. Record the restore test against the
   backup in the console.

**Not verified here:** PostgreSQL client tools were not installed on the development
machine, so a real `pg_dump`/`pg_restore` drill has not been run. Run it on the real
deployment before go-live and every week.

## Off-site and immutable copies

- Copy dumps and `APP_BUNDLE_DIR` to a separate cloud bucket/account with versioning and
  object lock (WORM) enabled.
- Restrict delete permission to a break-glass role; alert on delete or retention changes.
- Encrypt at rest and in transit; keep encryption keys in a KMS/vault separate from the
  backup bucket.
- Keep the retention period the bank's policy requires (often 30-90 days daily plus monthly
  and yearly copies).
- Test a restore from the off-site copy, not only from the local disk.

## Drill log template

| Date | Backup file | Size | SHA-256 match | Restore target | Integrity result | RTO minutes | Performed by | Notes |
|------|-------------|------|---------------|----------------|------------------|-------------|--------------|-------|
| | | | | | | | | |
