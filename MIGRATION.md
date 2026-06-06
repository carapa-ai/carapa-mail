# CarapaMail — PostgreSQL 17 → 18 Migration

## TL;DR

- **Staying on PG17?** Do nothing. Keep using `docker-compose.postgres.yml`.
- **Moving to PG18?** Run `./migrate-to-pg18.sh`, then use `docker-compose.postgres18.yml` from then on.
- **Fresh install, no existing data?** Just use `docker-compose.postgres18.yml` directly — no migration needed.

Your PG17 data is **never deleted** by the migration. It stays in the original
`pgdata` volume so you can roll back at any time.

## Why a migration is required (you can't just bump the tag)

Two independent breaking changes stack up between 17 and 18:

1. **On-disk format.** PostgreSQL major versions are not binary-compatible on
   disk. A PG17 data directory cannot be read by PG18 in place — you must dump
   and restore (or `pg_upgrade`).

2. **Docker image layout change (PG18+).** The official image moved `PGDATA`
   from `/var/lib/postgresql/data` to `/var/lib/postgresql/18/docker`, and moved
   the declared `VOLUME` to `/var/lib/postgresql`
   ([docker-library/postgres#1259](https://github.com/docker-library/postgres/pull/1259),
   [Docker Hub docs](https://hub.docker.com/_/postgres)).

   The dangerous part: if you point PG18 at an old `…/data` mount, it does **not**
   error — it boots a brand-new **empty** cluster, making it look like all your
   data vanished. That's why the PG18 compose mounts the parent directory and
   uses a **separate volume name** (`pgdata18`) that can never collide with the
   legacy `pgdata`.

## What the two compose files differ on

| | `docker-compose.postgres.yml` (PG17) | `docker-compose.postgres18.yml` (PG18) |
|---|---|---|
| image | `postgres:17-alpine` | `postgres:18.4-alpine` |
| volume mount | `pgdata:/var/lib/postgresql/data` | `pgdata18:/var/lib/postgresql` |
| `PGDATA` | image default (`…/data`) | image default (`…/18/docker`) — **not overridden** |

Everything else (ports, secrets, caps, `read_only`, healthcheck, limits) is identical.

## Automated path

```bash
cd carapa-mail
./migrate-to-pg18.sh
```

The script:

1. Dumps the running PG17 DB to `carapamail-pg17-<timestamp>.sql` (starts the
   legacy postgres first if it isn't running), and aborts if the dump looks empty.
2. `down`s the legacy stack — **volumes preserved**.
3. Brings up PG18 postgres on the fresh `pgdata18` volume.
4. Restores the dump into it (`psql -v ON_ERROR_STOP=1`).
5. Starts the full PG18 stack.

It runs with the same environment as normal `docker compose` usage (reads `.env`
for `SECRETS_DIR`, ports, etc.).

## Manual path (if you prefer to drive it yourself)

```bash
cd carapa-mail
L=docker-compose.postgres.yml
N=docker-compose.postgres18.yml

# 1. Dump from the running PG17 container
docker compose -f $L exec -T postgres pg_dump -U carapamail carapamail > carapamail-17.sql
grep -c "CREATE TABLE" carapamail-17.sql   # sanity check

# 2. Stop legacy (keeps the pgdata volume)
docker compose -f $L down

# 3. Start PG18 on the fresh volume
docker compose -f $N up -d postgres
#    wait until healthy:
until docker compose -f $N exec -T postgres pg_isready -U carapamail; do sleep 2; done

# 4. Restore
docker compose -f $N exec -T postgres psql -v ON_ERROR_STOP=1 -U carapamail carapamail < carapamail-17.sql

# 5. Bring up the app
docker compose -f $N up -d
```

## Verify

```bash
docker compose -f docker-compose.postgres18.yml exec postgres \
  psql -U carapamail carapamail -c '\dt'
```

Confirm your tables (accounts, quarantine, audit logs, rules, scan cache) and
row counts look right, and that the app's `/health` endpoint is green.

## Rollback

Nothing was destroyed, so rollback is just "use the old file again":

```bash
docker compose -f docker-compose.postgres18.yml down
docker compose -f docker-compose.postgres.yml up -d
```

The PG18 attempt lives entirely in `pgdata18`; your PG17 data is still in `pgdata`.

## Cleanup (only after you're confident)

Once PG18 is verified and you no longer want the fallback:

```bash
docker compose -f docker-compose.postgres18.yml down   # stop, keep pgdata18
docker volume ls | grep pgdata                         # find the exact legacy volume name
docker volume rm <project>_pgdata                       # e.g. carapa-mail_pgdata
```

You can also delete the `carapamail-pg17-*.sql` dump files at that point.

## Note on the gosu CVEs

The original reason this came up was a batch of Go-stdlib CVEs in
`/usr/local/bin/gosu` inside the postgres image. Those live in **upstream
postgres**, in a binary the entrypoint genuinely needs (it drops root → the
`postgres` user), so they can't simply be removed. They're also not reachable in
practice — gosu only does `setuid`/`exec` and never exercises the vulnerable
TLS/URL/x509 code paths. After migrating, re-scan PG18 (`./build.sh` or
`trivy image postgres:18.4-alpine`); if the same gosu version ships, the finding
is best handled with a documented `.trivyignore` rather than a code change.
