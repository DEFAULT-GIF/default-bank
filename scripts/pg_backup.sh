#!/usr/bin/env bash
# PostgreSQL backup for DEFAULT BANK: pg_dump custom format + SHA-256 + .meta JSON.
#
# Required: pg_dump on PATH and DATABASE_URL pointing to PostgreSQL, for example:
#   export DATABASE_URL="postgresql+psycopg://defaultbank:password@host:5432/default_bank"
# Optional: BACKUP_DIR (default: backend/backups)
#
# Restore:
#   pg_restore --clean --if-exists --no-owner --no-privileges \
#     -d "postgresql://USER:PASSWORD@HOST:5432/DB" <file>.dump
#   sha256sum -c <file>.dump.sha256
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if ! command -v pg_dump >/dev/null 2>&1; then
  echo "pg_dump is not installed or not on PATH. Install the PostgreSQL client tools and retry." >&2
  exit 1
fi

if [ -z "${DATABASE_URL:-}" ]; then
  echo "DATABASE_URL is not set. Export a PostgreSQL URL, for example:" >&2
  echo "  export DATABASE_URL=postgresql+psycopg://defaultbank:password@host:5432/default_bank" >&2
  exit 1
fi

PG_URL="$(printf '%s' "$DATABASE_URL" | sed -E 's#^postgresql\+[a-z0-9_]+://#postgresql://#')"
case "$PG_URL" in
  postgresql://*|postgres://*) ;;
  *)
    echo "DATABASE_URL must be a PostgreSQL URL. SQLite backups use the Recovery module." >&2
    exit 1
    ;;
esac

OUT_DIR="${BACKUP_DIR:-$ROOT/backend/backups}"
mkdir -p "$OUT_DIR"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DUMP="$OUT_DIR/defaultbank-pg-$STAMP.dump"
if [ -e "$DUMP" ]; then
  DUMP="$OUT_DIR/defaultbank-pg-$STAMP-$$.dump"
fi
NAME="$(basename "$DUMP")"

pg_dump --format=custom --no-owner --no-privileges --file="$DUMP" "$PG_URL"

if command -v sha256sum >/dev/null 2>&1; then
  SHA="$(sha256sum "$DUMP" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  SHA="$(shasum -a 256 "$DUMP" | awk '{print $1}')"
else
  echo "Neither sha256sum nor shasum is available; cannot write the checksum." >&2
  exit 1
fi

printf '%s  %s\n' "$SHA" "$NAME" > "$DUMP.sha256"

SIZE="$(wc -c < "$DUMP" | tr -d ' ')"
SAFE_URL="$(printf '%s' "$PG_URL" | sed -E 's#(://)[^@/]*@#\1***@#')"
TOOL_VERSION="$(pg_dump --version | head -1 | tr -d '\r')"
COMPLETED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

cat > "$DUMP.meta" <<EOF
{
  "filename": "$NAME",
  "format": "custom",
  "created_at": "$COMPLETED_AT",
  "size_bytes": $SIZE,
  "sha256": "$SHA",
  "database": "$SAFE_URL",
  "tool": "$TOOL_VERSION",
  "restore_command": "pg_restore --clean --if-exists --no-owner --no-privileges -d <postgresql-url> $NAME",
  "verify_command": "sha256sum -c $NAME.sha256"
}
EOF

echo "Backup written: $DUMP"
echo "Checksum file:  $DUMP.sha256"
echo "Metadata file:  $DUMP.meta"
echo "Restore with:   pg_restore --clean --if-exists --no-owner --no-privileges -d <postgresql-url> \"$DUMP\""
echo "Verify with:    (cd \"$OUT_DIR\" && sha256sum -c \"$NAME.sha256\")"
