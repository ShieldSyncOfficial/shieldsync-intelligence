#!/usr/bin/env bash
# Keep the edge functions' copy of the query language identical to the browser's.
set -euo pipefail
cd "$(dirname "$0")/.."
cp web/js/query-lang.js supabase/functions/_shared/query-lang.js
echo "synced web/js/query-lang.js -> supabase/functions/_shared/query-lang.js"
