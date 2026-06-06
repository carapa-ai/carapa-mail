#!/usr/bin/env bash
# ── CarapaMail — PostgreSQL 17 → 18 migration ─────────────────────────────────
# Dumps the running PG17 cluster, brings up the PG18 stack on a fresh volume,
# and restores the dump into it. The legacy PG17 data volume (pgdata) is left
# completely untouched as a fallback. See MIGRATION.md for the full rationale.
#
# Usage:   ./migrate-to-pg18.sh
# Env:     same as your normal compose usage (SECRETS_DIR, ports, etc. — read
#          from .env / your shell exactly as `docker compose` would).
set -euo pipefail

cd "$(dirname "$0")"

LEGACY="docker-compose.postgres.yml"     # PG17
PG18="docker-compose.postgres18.yml"     # PG18
DB="carapamail"
USER="carapamail"
STAMP="$(date +%Y%m%d-%H%M%S)"
DUMP="carapamail-pg17-${STAMP}.sql"

c_legacy() { docker compose -f "$LEGACY" "$@"; }
c_pg18()   { docker compose -f "$PG18"   "$@"; }

echo "══════════════════════════════════════════════════════════"
echo "  CarapaMail — PostgreSQL 17 → 18 migration"
echo "══════════════════════════════════════════════════════════"
echo "  Legacy compose : $LEGACY (PG17, volume pgdata — preserved)"
echo "  Target compose : $PG18 (PG18, volume pgdata18 — fresh)"
echo "  Dump file      : $DUMP"
echo ""
read -rp "Proceed? This stops the running stack briefly. [y/N] " ans
[[ "${ans,,}" == "y" ]] || { echo "Aborted."; exit 1; }

wait_healthy() {   # wait_healthy <compose-fn>
  local fn="$1" i
  echo -n "  waiting for postgres to accept connections"
  for i in $(seq 1 60); do
    if "$fn" exec -T postgres pg_isready -U "$USER" >/dev/null 2>&1; then
      echo " ✓"; return 0
    fi
    echo -n "."; sleep 2
  done
  echo " ✗"; echo "  postgres did not become ready in time" >&2; return 1
}

# ── 1. Dump from PG17 ─────────────────────────────────────────────────────────
echo ""
echo "[1/5] Dumping PG17 database..."
if ! c_legacy ps --status running --services 2>/dev/null | grep -qx postgres; then
  echo "  legacy postgres not running — starting it just for the dump"
  c_legacy up -d postgres
  wait_healthy c_legacy
fi
c_legacy exec -T postgres pg_dump -U "$USER" "$DB" > "$DUMP"

lines=$(grep -c "CREATE TABLE" "$DUMP" || true)
bytes=$(wc -c < "$DUMP")
echo "  wrote $DUMP (${bytes} bytes, ${lines} CREATE TABLE statements)"
if [[ "$bytes" -lt 100 || "$lines" -eq 0 ]]; then
  echo "  ⚠ dump looks empty — aborting before touching anything else." >&2
  echo "  ⚠ Your PG17 data is untouched. Investigate the dump above." >&2
  exit 1
fi

# ── 2. Stop legacy stack (volumes preserved) ──────────────────────────────────
echo ""
echo "[2/5] Stopping legacy stack (pgdata volume is preserved)..."
c_legacy down

# ── 3. Start PG18 (fresh cluster in pgdata18) ─────────────────────────────────
echo ""
echo "[3/5] Starting PG18 postgres on fresh volume pgdata18..."
c_pg18 up -d postgres
wait_healthy c_pg18

# ── 4. Restore ────────────────────────────────────────────────────────────────
echo ""
echo "[4/5] Restoring dump into PG18..."
c_pg18 exec -T postgres psql -v ON_ERROR_STOP=1 -U "$USER" "$DB" < "$DUMP"
echo "  restore completed"

# ── 5. Bring up the full PG18 stack ───────────────────────────────────────────
echo ""
echo "[5/5] Starting the full PG18 stack..."
c_pg18 up -d
wait_healthy c_pg18

echo ""
echo "══════════════════════════════════════════════════════════"
echo "  Migration complete."
echo "  • Verify the app, then check data is present, e.g.:"
echo "      docker compose -f $PG18 exec postgres psql -U $USER $DB -c '\\dt'"
echo "  • Dump kept at: $DUMP"
echo "  • Legacy PG17 data still in the 'pgdata' volume (fallback)."
echo "    Once you've confirmed PG18 is good, reclaim it with:"
echo "      docker volume rm \$(docker compose -f $LEGACY config --volumes | sed 's/^/<project>_/')  # or: docker volume ls"
echo "══════════════════════════════════════════════════════════"
