#!/usr/bin/env bash
# Runs the database tests against a throwaway local Postgres 15+ (no Supabase needed).
#   PGHOST/PGPORT/PGUSER must point at a server where you can create databases.
set -euo pipefail
cd "$(dirname "$0")/../.."
DB=ssi_test_$$
createdb "$DB"
trap 'dropdb "$DB"' EXIT
node supabase/tests/parity.js > /tmp/ssi_parity.sql
for f in supabase/tests/supabase_stub.sql supabase/migrations/*.sql /tmp/ssi_parity.sql supabase/tests/rls.sql; do
  psql -d "$DB" -q -tA -v ON_ERROR_STOP=1 -f "$f" 2>&1 | { grep -v "does not exist, skipping" || true; } | sed 's/^psql:[^ ]* NOTICE:  //'
done | tee /tmp/ssi_test.out
grep -q FAIL /tmp/ssi_test.out && { echo "Some checks FAILED"; exit 1; } || echo "All database checks passed"
