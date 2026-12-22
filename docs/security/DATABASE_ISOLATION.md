# Database Isolation and Key Management

DEFAULT BANK uses one SQLAlchemy schema for all organizations. Production startup now
refuses SQLite and requires PostgreSQL, because a file database cannot provide the role and
row isolation a bank needs.

## Preferred: database per bank

For regulated banks, give each bank its own PostgreSQL database (or at least its own
schema) and its own login role. Then a bug in one tenant query cannot read another bank's
rows. The platform database holds only platform accounts and app metadata; organization
queries go to the bank database through a separately configured runtime role.

This needs a deployment change, so it is not enabled in the code today. Plan it before
onboarding multiple real banks.

## Shared database: row-level security template

`infrastructure/postgres/rls_hardening.sql` is a template for a shared database:

1. Create `defaultbank_owner` (migrations and maintenance), `defaultbank_app` (runtime) and
   `defaultbank_ro` (reporting) roles.
2. The runtime role must not own tables. Owners bypass RLS unless `FORCE ROW LEVEL
   SECURITY` is used; the template sets both.
3. Policies compare `organization_id` with `current_setting('app.current_org_id', true)`.
   Platform rows with `organization_id IS NULL` stay readable.
4. The application must set `app.current_org_id` per request/transaction for organization
   traffic as a non-owner role. That application change is **not yet written**; do not
   enable the policies on existing production data before adding it and testing every
   route.
5. Test on a restored copy with two organizations. Check that queries, joins, counts and
   writes cannot cross the tenant boundary, then run the restore drill and enable in a
   maintenance window.

For platform tables without an `organization_id` column (for example `audit_logs`,
`rule_weights`), RLS is not useful; protect them with a separate platform role and
network/database access rules.

## Encryption and keys

- Encrypt database storage, backups and the `APP_BUNDLE_DIR` volume at rest. Use the
  cloud/provider disk encryption or PostgreSQL storage encryption.
- TOTP secrets are encrypted in the application with AES-256-GCM. The key is derived from
  `JWT_SECRET` with HKDF. Rotating `JWT_SECRET` makes existing TOTP secrets unreadable, so
  plan MFA re-enrolment and migrate to an external KMS key before rotating in production.
- Move `JWT_SECRET` and database credentials into a secrets manager or vault. Do not keep
  them in `.env` files on disk longer than needed.
- Rotate database passwords, `JWT_SECRET` and provider keys on a schedule (for example every
  90 days or immediately after staff departure or suspected exposure).
- Restrict database network access to the backend hosts only. Do not expose PostgreSQL to
  the internet.
