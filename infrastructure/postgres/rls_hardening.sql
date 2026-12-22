-- TEMPLATE: PostgreSQL tenant isolation hardening for DEFAULT BANK.
-- NOT applied by Alembic. Read docs/security/DATABASE_ISOLATION.md first.
--
-- Preferred option for a regulated bank: one database (or one schema) per bank
-- with a separate login role. Row-level security (RLS) is a second layer for a
-- shared database. The application must set app.current_org_id for each
-- transaction as a non-owner role for these policies to take effect.
--
-- Run as a database owner / administrator in a maintenance window after a backup
-- and restore drill. Test on a copy first.

-- 1. Separate roles: owner/migrations, runtime app, read-only reporting.
-- CREATE ROLE defaultbank_owner LOGIN PASSWORD '<strong-password>';
-- CREATE ROLE defaultbank_app LOGIN PASSWORD '<strong-password>';
-- CREATE ROLE defaultbank_ro LOGIN PASSWORD '<strong-password>';

-- 2. Runtime app role must not own tables (owners bypass RLS unless FORCE is set).
-- ALTER DATABASE default_bank OWNER TO defaultbank_owner;
-- GRANT CONNECT ON DATABASE default_bank TO defaultbank_app;
-- GRANT USAGE ON SCHEMA public TO defaultbank_app;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO defaultbank_app;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO defaultbank_app;
-- REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- 3. Enable and force RLS on organization-scoped tables, then add policies.
-- Platform-level rows (organization_id IS NULL) stay readable to platform roles.
-- The runtime role is assumed to be used for organization traffic only.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_users ON users
  USING (
    organization_id IS NULL
    OR organization_id = current_setting('app.current_org_id', true)
  )
  WITH CHECK (
    organization_id IS NULL
    OR organization_id = current_setting('app.current_org_id', true)
  );

ALTER TABLE organization_apps ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_apps FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_apps ON organization_apps
  USING (organization_id = current_setting('app.current_org_id', true))
  WITH CHECK (organization_id = current_setting('app.current_org_id', true));

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_events ON security_events
  USING (
    organization_id IS NULL
    OR organization_id = current_setting('app.current_org_id', true)
  )
  WITH CHECK (
    organization_id IS NULL
    OR organization_id = current_setting('app.current_org_id', true)
  );

ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_incidents ON incidents
  USING (
    organization_id IS NULL
    OR organization_id = current_setting('app.current_org_id', true)
  )
  WITH CHECK (
    organization_id IS NULL
    OR organization_id = current_setting('app.current_org_id', true)
  );

-- 4. Application change required before enabling the policies:
--    In the request/session dependency, after authentication resolves the user,
--    run: SELECT set_config('app.current_org_id', :organization_id, true);
--    Use a dedicated runtime DB role for organization routes. Platform routes
--    must use a different role or clear the setting; never let an organization
--    request set another organization's id.
--
-- 5. Verify with a test organization after applying:
--    BEGIN;
--    SET LOCAL ROLE defaultbank_app;
--    SELECT set_config('app.current_org_id', '<org-id>', true);
--    SELECT count(*) FROM organization_apps;  -- must only count that org
--    ROLLBACK;
