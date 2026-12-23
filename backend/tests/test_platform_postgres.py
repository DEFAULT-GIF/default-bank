"""PostgreSQL verification tests (migrations, round-trip, and tenant RLS isolation).

These tests run only when TEST_POSTGRES_URL is set to a PostgreSQL database that
may be migrated and written to (for example a CI service container). Without
the variable the tests are skipped, so the SQLite suite stays self-contained.
"""
from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_DIR = BACKEND_DIR.parent
RLS_TEMPLATE = REPO_DIR / "infrastructure" / "postgres" / "rls_hardening.sql"
PG_URL = os.environ.get("TEST_POSTGRES_URL", "").strip()

RLS_TABLES = ("users", "organization_apps", "security_events", "incidents")
RLS_POLICIES = (
    ("users", "tenant_users"),
    ("organization_apps", "tenant_apps"),
    ("security_events", "tenant_events"),
    ("incidents", "tenant_incidents"),
)
RLS_ROLE = "defaultbank_rls_test_app"

pytestmark = pytest.mark.skipif(
    not PG_URL,
    reason="TEST_POSTGRES_URL is not set; PostgreSQL path has not been verified.",
)


def _alembic_upgrade_head() -> None:
    env = os.environ.copy()
    env["DATABASE_URL"] = PG_URL
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(BACKEND_DIR),
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_alembic_upgrade_and_event_roundtrip_on_postgres():
    from sqlalchemy import create_engine, select, text
    from sqlalchemy.orm import Session

    _alembic_upgrade_head()

    from app.models import SecurityEvent

    engine = create_engine(PG_URL, pool_pre_ping=True)
    marker = f"pg-check-{uuid.uuid4().hex[:12]}"
    try:
        with Session(engine) as session:
            version = session.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            assert version
            event = SecurityEvent(
                source_module="identity",
                category="login_failure",
                severity="low",
                entity_id=marker,
                title="PostgreSQL round-trip check",
                description="Written by test_platform_postgres.py.",
                metadata_={"check": "postgres"},
                is_synthetic=True,
            )
            session.add(event)
            session.commit()
            loaded = list(
                session.scalars(
                    select(SecurityEvent).where(SecurityEvent.entity_id == marker)
                ).all()
            )
            assert len(loaded) == 1
            assert loaded[0].metadata_ == {"check": "postgres"}
            session.delete(loaded[0])
            session.commit()
            remaining = session.scalars(
                select(SecurityEvent).where(SecurityEvent.entity_id == marker)
            ).all()
            assert remaining == []
    finally:
        engine.dispose()


def test_rls_isolates_organizations_on_postgres():
    """Apply infrastructure/postgres/rls_hardening.sql and prove strict tenant isolation."""
    from sqlalchemy import create_engine, delete, text
    from sqlalchemy.exc import DBAPIError
    from sqlalchemy.orm import Session

    _alembic_upgrade_head()

    from app.models import Incident, Organization, OrganizationApp, SecurityEvent, User

    suffix = uuid.uuid4().hex[:10]
    org_a_id = f"rls-org-a-{suffix}"
    org_b_id = f"rls-org-b-{suffix}"
    user_a_id = f"rls-usr-a-{suffix}"
    user_b_id = f"rls-usr-b-{suffix}"
    app_a_id = f"rls-app-a-{suffix}"
    app_b_id = f"rls-app-b-{suffix}"
    evt_a_id = f"rls-evt-a-{suffix}"
    evt_b_id = f"rls-evt-b-{suffix}"
    inc_a_id = f"rls-inc-a-{suffix}"
    inc_b_id = f"rls-inc-b-{suffix}"
    cross_app_id = f"rls-cross-{suffix}"

    rls_sql = RLS_TEMPLATE.read_text(encoding="utf-8")
    engine = create_engine(PG_URL, pool_pre_ping=True)

    try:
        # 1. Seed two distinct banks (A and B) as table owner.
        with Session(engine) as session:
            session.add_all(
                [
                    Organization(
                        id=org_a_id,
                        name="Bank Alpha RLS",
                        slug=f"alpha-rls-{suffix}",
                        contact_email=f"a-{suffix}@bank.test",
                        status="active",
                    ),
                    Organization(
                        id=org_b_id,
                        name="Bank Beta RLS",
                        slug=f"beta-rls-{suffix}",
                        contact_email=f"b-{suffix}@bank.test",
                        status="active",
                    ),
                ]
            )
            session.flush()
            session.add_all(
                [
                    User(
                        id=user_a_id,
                        email=f"user-a-{suffix}@alpha.test",
                        full_name="Alpha User",
                        hashed_password="!",
                        role="org_viewer",
                        organization_id=org_a_id,
                        is_active=True,
                    ),
                    User(
                        id=user_b_id,
                        email=f"user-b-{suffix}@beta.test",
                        full_name="Beta User",
                        hashed_password="!",
                        role="org_viewer",
                        organization_id=org_b_id,
                        is_active=True,
                    ),
                    OrganizationApp(
                        id=app_a_id,
                        organization_id=org_a_id,
                        name="Alpha Portal",
                        slug=f"alpha-portal-{suffix}",
                        is_active=True,
                    ),
                    OrganizationApp(
                        id=app_b_id,
                        organization_id=org_b_id,
                        name="Beta Portal",
                        slug=f"beta-portal-{suffix}",
                        is_active=True,
                    ),
                    SecurityEvent(
                        id=evt_a_id,
                        source_module="identity",
                        category="login_failure",
                        severity="low",
                        entity_id=f"entity-a-{suffix}",
                        title="Alpha event",
                        organization_id=org_a_id,
                        is_synthetic=True,
                    ),
                    SecurityEvent(
                        id=evt_b_id,
                        source_module="identity",
                        category="login_failure",
                        severity="low",
                        entity_id=f"entity-b-{suffix}",
                        title="Beta event",
                        organization_id=org_b_id,
                        is_synthetic=True,
                    ),
                    Incident(
                        id=inc_a_id,
                        incident_number=f"INC-A-{suffix}",
                        title="Alpha incident",
                        organization_id=org_a_id,
                    ),
                    Incident(
                        id=inc_b_id,
                        incident_number=f"INC-B-{suffix}",
                        title="Beta incident",
                        organization_id=org_b_id,
                    ),
                ]
            )
            session.commit()

        # 2. Apply RLS template + non-superuser runtime role inside a rolled-back transaction.
        with engine.connect() as conn:
            trans = conn.begin()
            try:
                conn.execute(
                    text(
                        f"DO $$ BEGIN "
                        f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RLS_ROLE}') THEN "
                        f"CREATE ROLE {RLS_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE; "
                        f"END IF; END $$;"
                    )
                )
                conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {RLS_ROLE}"))
                for table in RLS_TABLES:
                    conn.execute(
                        text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO {RLS_ROLE}")
                    )
                # Execute the shipped RLS hardening template verbatim.
                conn.exec_driver_sql(rls_sql)
                conn.execute(text(f"SET LOCAL ROLE {RLS_ROLE}"))

                # 3a. Bank A sees Bank A rows and zero Bank B rows across every protected table.
                conn.execute(text("SELECT set_config('app.current_org_id', :org, true)"), {"org": org_a_id})
                assert conn.execute(
                    text("SELECT count(*) FROM organization_apps WHERE id = :id"), {"id": app_a_id}
                ).scalar_one() == 1
                assert conn.execute(
                    text("SELECT count(*) FROM organization_apps WHERE id = :id"), {"id": app_b_id}
                ).scalar_one() == 0
                assert conn.execute(
                    text("SELECT count(*) FROM users WHERE id = :id"), {"id": user_a_id}
                ).scalar_one() == 1
                assert conn.execute(
                    text("SELECT count(*) FROM users WHERE id = :id"), {"id": user_b_id}
                ).scalar_one() == 0
                assert conn.execute(
                    text("SELECT count(*) FROM security_events WHERE id = :id"), {"id": evt_a_id}
                ).scalar_one() == 1
                assert conn.execute(
                    text("SELECT count(*) FROM security_events WHERE id = :id"), {"id": evt_b_id}
                ).scalar_one() == 0
                assert conn.execute(
                    text("SELECT count(*) FROM incidents WHERE id = :id"), {"id": inc_a_id}
                ).scalar_one() == 1
                assert conn.execute(
                    text("SELECT count(*) FROM incidents WHERE id = :id"), {"id": inc_b_id}
                ).scalar_one() == 0

                # 3b. Cross-tenant UPDATE and DELETE from Bank A affect 0 rows of Bank B.
                upd = conn.execute(
                    text("UPDATE organization_apps SET name = 'Tampered' WHERE id = :id"),
                    {"id": app_b_id},
                )
                assert upd.rowcount == 0
                dele = conn.execute(
                    text("DELETE FROM security_events WHERE id = :id"), {"id": evt_b_id}
                )
                assert dele.rowcount == 0

                # 3c. Cross-tenant INSERT from Bank A targeting Bank B is blocked by WITH CHECK.
                with pytest.raises(DBAPIError) as exc_info:
                    with conn.begin_nested():
                        conn.execute(
                            text(
                                "INSERT INTO organization_apps "
                                "(id, organization_id, name, slug, description, embed_url, is_active, "
                                "bundle_sha256, bundle_size_bytes, bundle_file_count, bundle_uploaded_by, "
                                "bundle_status, bundle_approved_by, bundle_review_note, bundle_scan_summary, "
                                "is_demo, created_by, created_at, updated_at) "
                                "VALUES (:id, :org_b, 'Evil', :slug, '', '', true, '', 0, 0, '', '', '', '', "
                                "'{}'::json, false, 'attacker', now(), now())"
                            ),
                            {"id": cross_app_id, "org_b": org_b_id, "slug": f"cross-{suffix}"},
                        )
                assert "row-level security" in str(exc_info.value).lower()

                # 3d. Bank B sees Bank B rows and zero Bank A rows.
                conn.execute(text("SELECT set_config('app.current_org_id', :org, true)"), {"org": org_b_id})
                assert conn.execute(
                    text("SELECT count(*) FROM organization_apps WHERE id = :id"), {"id": app_b_id}
                ).scalar_one() == 1
                assert conn.execute(
                    text("SELECT count(*) FROM organization_apps WHERE id = :id"), {"id": app_a_id}
                ).scalar_one() == 0
                assert conn.execute(
                    text("SELECT count(*) FROM users WHERE id = :id"), {"id": user_a_id}
                ).scalar_one() == 0
                assert conn.execute(
                    text("SELECT count(*) FROM security_events WHERE id = :id"), {"id": evt_a_id}
                ).scalar_one() == 0
                assert conn.execute(
                    text("SELECT count(*) FROM incidents WHERE id = :id"), {"id": inc_a_id}
                ).scalar_one() == 0

                # 3e. Empty or unset tenant context sees zero rows belonging to either bank.
                for reset_sql in ("RESET app.current_org_id", "SELECT set_config('app.current_org_id', '', true)"):
                    conn.execute(text(reset_sql))
                    assert conn.execute(
                        text("SELECT count(*) FROM organization_apps WHERE id IN (:a, :b)"),
                        {"a": app_a_id, "b": app_b_id},
                    ).scalar_one() == 0
                    assert conn.execute(
                        text("SELECT count(*) FROM users WHERE id IN (:a, :b)"),
                        {"a": user_a_id, "b": user_b_id},
                    ).scalar_one() == 0
                    assert conn.execute(
                        text("SELECT count(*) FROM security_events WHERE id IN (:a, :b)"),
                        {"a": evt_a_id, "b": evt_b_id},
                    ).scalar_one() == 0
                    assert conn.execute(
                        text("SELECT count(*) FROM incidents WHERE id IN (:a, :b)"),
                        {"a": inc_a_id, "b": inc_b_id},
                    ).scalar_one() == 0
            finally:
                trans.rollback()

        # 4. Confirm Bank B's rows are completely intact after the rolled-back RLS test.
        with Session(engine) as session:
            app_b = session.get(OrganizationApp, app_b_id)
            assert app_b is not None and app_b.name == "Beta Portal"
            assert session.get(SecurityEvent, evt_b_id) is not None
    finally:
        # Clean up test records even if assertions fail.
        with Session(engine) as session:
            session.execute(delete(Incident).where(Incident.id.in_([inc_a_id, inc_b_id])))
            session.execute(delete(SecurityEvent).where(SecurityEvent.id.in_([evt_a_id, evt_b_id])))
            session.execute(
                delete(OrganizationApp).where(OrganizationApp.id.in_([app_a_id, app_b_id, cross_app_id]))
            )
            session.execute(delete(User).where(User.id.in_([user_a_id, user_b_id])))
            session.execute(delete(Organization).where(Organization.id.in_([org_a_id, org_b_id])))
            session.commit()
        engine.dispose()
