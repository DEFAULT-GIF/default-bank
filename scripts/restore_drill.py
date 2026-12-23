#!/usr/bin/env python3
"""Backup and restore drill for SQLite and PostgreSQL databases.

SQLite mode (default):
  Takes a consistent online backup copy into a temp directory, checks SHA-256
  and ``PRAGMA integrity_check``, counts key tables, then removes temp files.

PostgreSQL mode (``--postgres-url``):
  Takes a real custom-format ``pg_dump`` into a temp directory, computes
  SHA-256, creates a temporary database, runs ``pg_restore --exit-on-error``,
  verifies required tables, ``alembic_version``, and matching row counts, then
  drops the temporary database and deletes the dump file.

Exit code 0 means the drill passed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

KEY_TABLES = ("users", "audit_logs", "organization_apps")
REQUIRED_TABLES = ("users", "audit_logs", "alembic_version")
TEMP_DB_RE = re.compile(r"^default_bank_drill_[0-9a-f]{12}$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 256), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_postgres_url(url: str) -> str:
    """Strip SQLAlchemy driver suffixes such as ``+psycopg`` from a Postgres URL."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if "+" in scheme:
        scheme = scheme.split("+", 1)[0]
    if scheme == "postgres":
        scheme = "postgresql"
    if scheme != "postgresql":
        raise ValueError(f"Not a PostgreSQL URL: {scheme}")
    return urlunsplit((scheme, parsed.netloc, parsed.path, parsed.query, parsed.fragment))


def mask_postgres_url(url: str) -> str:
    """Return a PostgreSQL URL with any password redacted for safe logging."""
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port else ""
    if parsed.username:
        auth = f"{parsed.username}:***@" if parsed.password is not None else f"{parsed.username}@"
    else:
        auth = ""
    return urlunsplit((parsed.scheme, f"{auth}{host}{port}", parsed.path, "", ""))


def _pg_env(url: str, *, database: str | None = None) -> tuple[dict[str, str], str]:
    """Build libpq environment variables without placing credentials in CLI args."""
    normalized = normalize_postgres_url(url)
    parsed = urlsplit(normalized)
    db_name = database if database is not None else (parsed.path.lstrip("/") or "postgres")
    env = os.environ.copy()
    if parsed.hostname:
        env["PGHOST"] = parsed.hostname
    if parsed.port:
        env["PGPORT"] = str(parsed.port)
    if parsed.username:
        env["PGUSER"] = unquote(parsed.username)
    if parsed.password is not None:
        env["PGPASSWORD"] = unquote(parsed.password)
    env["PGDATABASE"] = db_name
    return env, db_name


def _run_cmd(args: list[str], env: dict[str, str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _psql_scalar(env: dict[str, str], sql: str) -> str:
    proc = _run_cmd(
        ["psql", "-v", "ON_ERROR_STOP=1", "-At", "-c", sql],
        env=env,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"psql exited with {proc.returncode}")
    return proc.stdout.strip()


def _pg_tables_and_counts(env: dict[str, str]) -> tuple[set[str], dict[str, int], str]:
    raw_tables = _psql_scalar(
        env,
        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;",
    )
    tables = {line.strip() for line in raw_tables.splitlines() if line.strip()}
    counts: dict[str, int] = {}
    for name in KEY_TABLES:
        if name in tables:
            counts[name] = int(_psql_scalar(env, f'SELECT COUNT(*) FROM public."{name}";'))
    alembic_version = ""
    if "alembic_version" in tables:
        alembic_version = _psql_scalar(env, "SELECT version_num FROM public.alembic_version LIMIT 1;")
    return tables, counts, alembic_version


def _drop_temp_db(admin_env: dict[str, str], temp_db: str) -> None:
    if not TEMP_DB_RE.fullmatch(temp_db):
        raise ValueError(f"Refusing to drop unexpected database name: {temp_db}")
    proc = _run_cmd(["dropdb", "--if-exists", "--force", temp_db], admin_env)
    if proc.returncode != 0:
        _run_cmd(["dropdb", "--if-exists", temp_db], admin_env)


def run_postgres_drill(postgres_url: str) -> dict:
    started = datetime.now(timezone.utc).isoformat()
    t0 = time.monotonic()
    try:
        normalized = normalize_postgres_url(postgres_url)
    except ValueError as exc:
        return {"ok": False, "backend": "postgresql", "started_at": started, "error": str(exc)}

    masked = mask_postgres_url(normalized)
    missing_tools = [
        tool for tool in ("pg_dump", "pg_restore", "psql", "createdb", "dropdb") if shutil.which(tool) is None
    ]
    if missing_tools:
        return {
            "ok": False,
            "backend": "postgresql",
            "started_at": started,
            "source": masked,
            "error": f"Missing PostgreSQL client tools: {', '.join(missing_tools)}",
        }

    source_env, source_db = _pg_env(normalized)
    admin_env, _ = _pg_env(normalized, database="postgres")
    temp_db = f"default_bank_drill_{secrets.token_hex(6)}"
    assert TEMP_DB_RE.fullmatch(temp_db)
    restore_env, _ = _pg_env(normalized, database=temp_db)

    try:
        _, source_counts, source_version = _pg_tables_and_counts(source_env)
        with tempfile.TemporaryDirectory(prefix="defaultbank-pg-drill-") as tmp:
            dump_path = Path(tmp) / "restore-check.pgc"
            dump_proc = _run_cmd(
                [
                    "pg_dump",
                    "--format=custom",
                    "--no-owner",
                    "--no-privileges",
                    f"--file={dump_path}",
                    source_db,
                ],
                source_env,
            )
            if dump_proc.returncode != 0:
                return {
                    "ok": False,
                    "backend": "postgresql",
                    "started_at": started,
                    "source": masked,
                    "error": f"pg_dump failed: {dump_proc.stderr.strip()}",
                }
            dump_size = dump_path.stat().st_size
            dump_sha256 = sha256_file(dump_path)
            if dump_size == 0:
                return {
                    "ok": False,
                    "backend": "postgresql",
                    "started_at": started,
                    "source": masked,
                    "error": "pg_dump produced an empty archive.",
                }

            create_proc = _run_cmd(["createdb", temp_db], admin_env)
            if create_proc.returncode != 0:
                return {
                    "ok": False,
                    "backend": "postgresql",
                    "started_at": started,
                    "source": masked,
                    "error": f"createdb failed: {create_proc.stderr.strip()}",
                }
            try:
                restore_proc = _run_cmd(
                    [
                        "pg_restore",
                        "--exit-on-error",
                        "--no-owner",
                        "--no-privileges",
                        "--dbname",
                        temp_db,
                        str(dump_path),
                    ],
                    restore_env,
                )
                if restore_proc.returncode != 0:
                    return {
                        "ok": False,
                        "backend": "postgresql",
                        "started_at": started,
                        "source": masked,
                        "dump_size_bytes": dump_size,
                        "dump_sha256": dump_sha256,
                        "error": f"pg_restore failed: {restore_proc.stderr.strip()}",
                    }
                restored_tables, restored_counts, restored_version = _pg_tables_and_counts(restore_env)
            finally:
                _drop_temp_db(admin_env, temp_db)

        missing_tables = [name for name in REQUIRED_TABLES if name not in restored_tables]
        counts_match = source_counts == restored_counts
        version_match = bool(restored_version) and restored_version == source_version
        ok = not missing_tables and counts_match and version_match
        return {
            "ok": ok,
            "backend": "postgresql",
            "started_at": started,
            "elapsed_seconds": round(time.monotonic() - t0, 3),
            "source": masked,
            "dump_size_bytes": dump_size,
            "dump_sha256": dump_sha256,
            "alembic_version": restored_version,
            "alembic_version_match": version_match,
            "missing_tables": missing_tables,
            "source_row_counts": source_counts,
            "restored_row_counts": restored_counts,
            "counts_match": counts_match,
            "note": "Temporary database dropped and dump removed after verification.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "backend": "postgresql",
            "started_at": started,
            "source": masked,
            "error": str(exc),
        }


def run_drill(source: Path) -> dict:
    source = source.resolve()
    if not source.is_file():
        return {"ok": False, "backend": "sqlite", "error": f"Source database not found: {source}"}
    started = datetime.now(timezone.utc).isoformat()
    with tempfile.TemporaryDirectory(prefix="defaultbank-drill-") as tmp:
        dest = Path(tmp) / "restore-check.db"
        src = sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True)
        try:
            dst = sqlite3.connect(str(dest))
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        backup_sha256 = sha256_file(dest)
        conn = sqlite3.connect(f"file:{dest.as_posix()}?mode=ro", uri=True)
        try:
            integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
            integrity = str(integrity_row[0]) if integrity_row else "missing"
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            missing = [name for name in REQUIRED_TABLES if name not in tables]
            counts = {
                name: int(conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0])
                for name in KEY_TABLES
                if name in tables
            }
        finally:
            conn.close()
        backup_size = dest.stat().st_size
    ok = integrity == "ok" and not missing
    return {
        "ok": ok,
        "backend": "sqlite",
        "started_at": started,
        "source": str(source),
        "source_size_bytes": source.stat().st_size,
        "backup_size_bytes": backup_size,
        "backup_sha256": backup_sha256,
        "integrity_check": integrity,
        "missing_tables": missing,
        "row_counts": counts,
        "note": "Temp backup removed after the check. Store off-site backups separately.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a SQLite or PostgreSQL backup and restore drill.")
    parser.add_argument(
        "--source",
        default=str(Path(__file__).resolve().parents[1] / "backend" / "default_bank.db"),
        help="Path to the SQLite database (default: backend/default_bank.db)",
    )
    parser.add_argument(
        "--postgres-url",
        default="",
        help="PostgreSQL connection URL to run a real pg_dump/pg_restore drill.",
    )
    args = parser.parse_args()
    if args.postgres_url.strip():
        result = run_postgres_drill(args.postgres_url)
    else:
        result = run_drill(Path(args.source))
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
