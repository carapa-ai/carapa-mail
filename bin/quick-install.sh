#!/usr/bin/env bash
# CarapaMail quick installer.
#
# Runs from an extracted `carapa-mail-deploy` bundle (MANIFEST.json beside the
# bin/ directory, published images are pulled) or from a git checkout (images
# are built from source). Needs only docker with the compose plugin; no git.
#
# Layout it creates:
#   <release dir>   the bundle or checkout this script lives in, never written to
#   <deploy dir>    .env, docker-compose.override.yml, .install-state (default ~/carapa/deploy/carapa-mail)
#   <secrets dir>   Docker secret files (default ~/.carapa/secrets/mail)
set -euo pipefail

PROJECT="carapa-mail"
PG_MAJOR=18
BASE_FILE="docker-compose.yml"
PG_FILE="docker-compose.postgres18.yml"
WEBMAIL_FILE="docker-compose.webmail.yml"

usage() {
  cat <<'USAGE'
Usage: bin/quick-install.sh [options]

  --deploy-dir <dir>        Where .env and the generated compose override live
                            (default: ${INSTALL_DIR:-$HOME/carapa}/deploy/carapa-mail)
  --secrets-dir <dir>       Where the Docker secret files live (default: ~/.carapa/secrets/mail)
  --images prebuilt|build   prebuilt: pull the images named in MANIFEST.json (default in a bundle)
                            build:    build from this git checkout (default in a checkout)
  --image-namespace <ns>    Docker Hub namespace of the published images (default: carapaai)
  --postgres                Use PostgreSQL 18 instead of SQLite
  --webmail                 Add the SnappyMail webmail (needs ALLOW_INSECURE_AUTH=true, set for you)
  --mcp                     Enable the MCP server on port 3477
  --lan                     Publish SMTP/IMAP/HTTP on all interfaces instead of 127.0.0.1 (insecure)
  --non-interactive         Never prompt
  -h, --help                Show this help

Re-running updates images and compose files and keeps .env, secrets and data.
USAGE
}

log() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# ── Arguments ───────────────────────────────────────────────────────────────
INSTALL_DIR="${INSTALL_DIR:-$HOME/carapa}"
DEPLOY_DIR="" SECRETS_DIR="" IMAGES="" NAMESPACE="" NAMESPACE_SET=0
WANT_POSTGRES=0 WANT_WEBMAIL=0 WANT_MCP=0 WANT_LAN=0 NON_INTERACTIVE=0

while [[ $# -gt 0 ]]; do
  opt="$1"
  case "$opt" in
    -h|--help) usage; exit 0 ;;
    --postgres) WANT_POSTGRES=1; shift; continue ;;
    --webmail) WANT_WEBMAIL=1; shift; continue ;;
    --mcp) WANT_MCP=1; shift; continue ;;
    --lan) WANT_LAN=1; shift; continue ;;
    --non-interactive) NON_INTERACTIVE=1; shift; continue ;;
    --deploy-dir|--secrets-dir|--images|--image-namespace|--*=*)
      if [[ "$opt" == *=* ]]; then
        val="${opt#*=}"; opt="${opt%%=*}"; shift
      else
        [[ $# -ge 2 ]] || die "$opt needs a value"
        val="$2"; shift 2
      fi
      case "$opt" in
        --deploy-dir) DEPLOY_DIR="$val" ;;
        --secrets-dir) SECRETS_DIR="$val" ;;
        --images) IMAGES="$val" ;;
        --image-namespace) NAMESPACE="$val"; NAMESPACE_SET=1 ;;
        *) usage >&2; die "unknown argument: $opt" ;;
      esac
      ;;
    *) usage >&2; die "unknown argument: $opt" ;;
  esac
done

abs_path() {
  case "$1" in
    /*) printf '%s' "$1" ;;
    *) printf '%s/%s' "$PWD" "$1" ;;
  esac
}
check_path() {
  [[ "$2" =~ ^/[A-Za-z0-9._/@+=-]+$ ]] || die "$1 '$2' must be an absolute path made of letters, digits and . _ / @ + = - (no spaces)"
}

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_DIR="$(abs_path "${DEPLOY_DIR:-$INSTALL_DIR/deploy/carapa-mail}")"
SECRETS_DIR_FLAG="$SECRETS_DIR"
SECRETS_DIR="$(abs_path "${SECRETS_DIR:-$HOME/.carapa/secrets/mail}")"
NAMESPACE="${NAMESPACE:-carapaai}"
check_path "release directory" "$SRC"
check_path "--deploy-dir" "$DEPLOY_DIR"
check_path "--secrets-dir" "$SECRETS_DIR"
[[ "$NAMESPACE" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "--image-namespace must match [a-z0-9][a-z0-9_-]*"

if [[ -z "$IMAGES" ]]; then
  if [[ -f "$SRC/MANIFEST.json" ]]; then IMAGES=prebuilt; else IMAGES=build; fi
fi
case "$IMAGES" in
  prebuilt) [[ -f "$SRC/MANIFEST.json" ]] || die "--images prebuilt needs MANIFEST.json next to bin/ (extract the carapa-mail-deploy bundle)" ;;
  build) [[ -f "$SRC/Dockerfile" ]] || die "--images build needs a git checkout of carapa-mail (no Dockerfile in $SRC)" ;;
  *) die "--images must be prebuilt or build" ;;
esac

for f in "$BASE_FILE" "$PG_FILE" "$WEBMAIL_FILE" .env.example prompts webmail/entrypoint.sh; do
  [[ -e "$SRC/$f" ]] || die "$SRC/$f is missing; the release directory is incomplete"
done

# ── Prerequisites ───────────────────────────────────────────────────────────
command -v docker >/dev/null 2>&1 || die "docker is not installed or not in PATH"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin (v2) is required"
docker info >/dev/null 2>&1 || die "cannot talk to the Docker daemon (is it running, and are you in the docker group?)"
# The generated override drops networks with the `!override` tag (Compose 2.24.4).
COMPOSE_VERSION="$(docker compose version --short 2>/dev/null | sed 's/^v//')"
version_ge() { [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" == "$2" ]]; }
version_ge "${COMPOSE_VERSION:-0}" 2.24.4 || die "Docker Compose ${COMPOSE_VERSION:-(unknown version)} is too old; 2.24.4 or newer is required"

# ── State, .env helpers ─────────────────────────────────────────────────────
STATE_FILE="$DEPLOY_DIR/.install-state"
ENV_FILE="$DEPLOY_DIR/.env"
OVERRIDE_FILE="$DEPLOY_DIR/docker-compose.override.yml"

state_get() {
  [[ -f "$STATE_FILE" ]] || return 0
  sed -n "s/^$1=//p" "$STATE_FILE" | tail -n 1
}

env_get() {
  [[ -f "$ENV_FILE" ]] || return 0
  awk -v k="$1" '
    index($0, k "=") == 1 { v = substr($0, length(k) + 2) }
    END { sub(/^[ \t]+/, "", v); sub(/[ \t]*(#.*)?$/, "", v); print v }' "$ENV_FILE"
}

# set_env KEY VALUE: replace the active line, else the first commented-out one, else append.
set_env() {
  local key="$1" value="$2" mode tmp
  if grep -q "^${key}=" "$ENV_FILE"; then mode=active
  elif grep -q "^#[[:space:]]*${key}=" "$ENV_FILE"; then mode=commented
  else mode=append; fi
  tmp="$(mktemp "$ENV_FILE.XXXXXX")"
  K="$key" V="$value" M="$mode" awk '
    BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"]; m = ENVIRON["M"]; done = 0 }
    !done && m == "active" && index($0, k "=") == 1 { print k "=" v; done = 1; next }
    !done && m == "commented" && $0 ~ ("^#[ \t]*" k "=") { print k "=" v; done = 1; next }
    { print }
    END { if (m == "append") print k "=" v }' "$ENV_FILE" > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$ENV_FILE"
}

write_file() {
  local f="$1" tmp
  tmp="$(mktemp "$f.XXXXXX")"
  cat > "$tmp"
  chmod 644 "$tmp"
  if [[ -f "$f" ]] && cmp -s "$tmp" "$f"; then rm -f "$tmp"; else mv "$tmp" "$f"; fi
}

# An earlier --image-namespace sticks until another one is given.
STATE_NS="$(state_get NAMESPACE)"
if [[ "$NAMESPACE_SET" -eq 0 && -n "$STATE_NS" ]]; then NAMESPACE="$STATE_NS"; NAMESPACE_SET=1; fi

# ── Manifest ────────────────────────────────────────────────────────────────
manifest_get() {
  { tr -d '\r\n' < "$SRC/MANIFEST.json" | grep -o "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" | head -n 1 || true; } \
    | sed -E 's/^[^:]*:[[:space:]]*"(.*)"$/\1/'
}
# A manifest value is a tag ("0.9.0") or a full reference ("ns/repo:0.9.0").
image_ref() {
  local repo="$1" v
  v="$(manifest_get "$repo")"
  [[ -n "$v" ]] || die "MANIFEST.json has no image for $repo"
  case "$v" in
    */*|*:*)
      if [[ "$NAMESPACE_SET" -eq 1 ]]; then printf '%s/%s' "$NAMESPACE" "${v##*/}"; else printf '%s' "$v"; fi ;;
    *) printf '%s/%s:%s' "$NAMESPACE" "$repo" "$v" ;;
  esac
}

if [[ "$IMAGES" == prebuilt ]]; then
  VERSION="$(manifest_get version)"
  IMG_MAIL="$(image_ref carapa-mail)"
  IMG_WEBMAIL="$(image_ref carapa-mail-webmail)"
  IMG_PG="$(image_ref carapa-mail-postgres)"
  [[ "$IMG_PG" == *"-pg${PG_MAJOR}" ]] || die "MANIFEST.json names $IMG_PG, but this installer supports PostgreSQL $PG_MAJOR only"
else
  VERSION="$(sed -nE 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$SRC/package.json" | head -n 1)"
  IMG_MAIL="" IMG_WEBMAIL="" IMG_PG=""
fi
[[ -n "$VERSION" ]] || die "cannot determine the CarapaMail version"

# ── Variant ─────────────────────────────────────────────────────────────────
STATE_DB="$(state_get DB)"
STATE_PG="$(state_get PG_MAJOR)"
if [[ "$WANT_POSTGRES" -eq 1 ]]; then DB=postgres; else DB="${STATE_DB:-sqlite}"; fi
WEBMAIL=0
if [[ "$WANT_WEBMAIL" -eq 1 || "$(state_get WEBMAIL)" == 1 ]]; then WEBMAIL=1; fi

if [[ -n "$STATE_DB" && "$STATE_DB" != "$DB" ]]; then
  die "this install uses $STATE_DB; switching to $DB would start with an empty database and does not move your data. Keep using $STATE_DB, or remove the install on purpose (docker compose down -v, which deletes its data) before choosing the other database"
fi
if [[ -z "$STATE_DB" && "$DB" == sqlite ]] && docker volume inspect "${PROJECT}_pgdata${PG_MAJOR}" >/dev/null 2>&1; then
  die "found a PostgreSQL $PG_MAJOR volume (${PROJECT}_pgdata${PG_MAJOR}) from an earlier CarapaMail install. Starting SQLite would show an empty install. Re-run with --postgres to keep using it, or remove that install and its volumes on purpose first"
fi
if [[ "$DB" == postgres ]]; then
  if [[ -n "$STATE_PG" && "$STATE_PG" != "$PG_MAJOR" ]]; then
    die "this install runs PostgreSQL $STATE_PG and this bundle ships PostgreSQL $PG_MAJOR. A major upgrade is not automatic: dump and restore by hand (see MIGRATION.md and migrate-to-pg18.sh in the repository), then retry"
  fi
  if [[ -z "$STATE_PG" ]] && docker volume inspect "${PROJECT}_pgdata" >/dev/null 2>&1 \
     && ! docker volume inspect "${PROJECT}_pgdata${PG_MAJOR}" >/dev/null 2>&1; then
    die "found a PostgreSQL 17 volume (${PROJECT}_pgdata). PostgreSQL $PG_MAJOR cannot open it and would start an empty database. Migrate it by hand first (MIGRATION.md, migrate-to-pg18.sh in the repository), then retry"
  fi
fi

if [[ "$DB" == postgres ]]; then COMPOSE_BASE="$PG_FILE"; else COMPOSE_BASE="$BASE_FILE"; fi

# ── --lan confirmation ──────────────────────────────────────────────────────
LAN_WARNING="--lan publishes SMTP, IMAP and the admin HTTP port on ALL network interfaces. Anyone who can reach this host can reach them, and with webmail enabled plaintext (non-TLS) logins are accepted. Use it only on a trusted network or behind a firewall."
if [[ "$WANT_LAN" -eq 1 ]]; then
  printf 'WARNING: %s\n' "$LAN_WARNING" >&2
  if [[ "$NON_INTERACTIVE" -eq 0 && -t 0 && -t 1 ]]; then
    read -r -p "Continue? [y/N] " answer
    [[ "$answer" == [yY]* ]] || die "aborted"
  fi
fi

# ── Directories and secrets ─────────────────────────────────────────────────
mkdir -p "$DEPLOY_DIR"
chmod 700 "$DEPLOY_DIR"

# A secrets dir named in .env (earlier install, e.g. by the CarapaBoard installer) wins
# unless --secrets-dir is given explicitly.
if [[ -z "$SECRETS_DIR_FLAG" ]]; then
  existing_secrets="$(env_get SECRETS_DIR)"
  if [[ -n "$existing_secrets" && "$existing_secrets" != "$SECRETS_DIR" ]]; then
    check_path "SECRETS_DIR in $ENV_FILE" "$existing_secrets"
    SECRETS_DIR="$existing_secrets"
  fi
fi

umask 077
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

# The container runs as UID 1000 and sees each secret file with its host owner and mode.
# UID 1000 or root owns the files mode 600 (root hands them to 1000). Any other user cannot
# chown without sudo, so the files are 644 inside the 700 directory: other host users cannot
# reach them, the container (a different UID) can read them.
HOST_UID="$(id -u)"
SECRET_MODE=600
if [[ "$HOST_UID" != 0 && "$HOST_UID" != 1000 ]]; then SECRET_MODE=644; fi
fix_secret_perms() {
  chmod "$SECRET_MODE" "$1" 2>/dev/null || true
  if [[ "$HOST_UID" == 0 ]]; then chown 1000:1000 "$1" 2>/dev/null || true; fi
}

random_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1" | tr -d '\n'
  else
    head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}
ensure_secret() { # name bytes (0 = empty file)
  local f="$SECRETS_DIR/$1"
  if [[ ! -e "$f" ]]; then
    if [[ "$2" -eq 0 ]]; then : > "$f"; else random_hex "$2" > "$f"; fi
  fi
  fix_secret_perms "$f"
}
ensure_secret carapa_mail_token 32
ensure_secret carapa_mail_encryption_key 32
ensure_secret anthropic_api_key 0
if [[ "$DB" == postgres ]]; then ensure_secret carapa_mail_postgres 24; fi
umask 022

# ── .env ────────────────────────────────────────────────────────────────────
FIRST_INSTALL=0
if [[ ! -f "$ENV_FILE" ]]; then
  FIRST_INSTALL=1
  ( umask 077; cp "$SRC/.env.example" "$ENV_FILE" )
  chmod 600 "$ENV_FILE"
  set_env BIND_HOST 0.0.0.0           # inside the container; the published ports are limited by PUBLISH_ADDR
  set_env PUBLISH_ADDR 127.0.0.1
  set_env ALLOW_INSECURE_AUTH false
  if [[ ! -s "$SECRETS_DIR/anthropic_api_key" ]]; then set_env AI_FEATURES_ENABLED false; fi
fi
set_env SECRETS_DIR "$SECRETS_DIR"
if [[ "$WANT_LAN" -eq 1 ]]; then set_env PUBLISH_ADDR 0.0.0.0; fi
if [[ "$WEBMAIL" -eq 1 && ( "$WANT_WEBMAIL" -eq 1 || "$FIRST_INSTALL" -eq 1 ) ]]; then
  set_env ALLOW_INSECURE_AUTH true    # SnappyMail reaches the IMAP/SMTP proxy over the internal network without TLS
fi
if [[ "$WANT_MCP" -eq 1 ]]; then
  set_env MCP_ENABLED true
  set_env MCP_PORT 3477
  set_env MCP_PUBLIC_URL "http://${PROJECT}-carapamail-1:3477/mcp"
fi

# ── Networks ────────────────────────────────────────────────────────────────
# CarapaMail itself does not need these (nothing in src/ refers to them). They are the
# CarapaBox networks: egress_proxy reaches the box api-relay, agent_egress is where sandbox
# agents reach CarapaMail's MCP server by container name. CarapaBox's egress-proxy Compose
# project creates them as internal networks and refuses to start when a network of that
# name exists that it did not create, so this installer never creates them: it joins the
# ones that exist and leaves the others out. Re-run after installing CarapaBox to join them.
JOIN_NETS=() MISSING_NETS=()
for net in egress_proxy agent_egress; do
  if docker network inspect "$net" >/dev/null 2>&1; then
    JOIN_NETS+=("$net")
    if [[ -z "$(docker network inspect -f '{{index .Labels "com.docker.compose.network"}}' "$net" 2>/dev/null)" ]]; then
      log "Warning: the network $net was not created by CarapaBox. CarapaBox's egress proxy will not start while it exists; remove it (docker network rm $net, after stopping the containers on it) before installing CarapaBox."
    fi
  else
    MISSING_NETS+=("$net")
  fi
done

# ── Generated compose override ──────────────────────────────────────────────
generate_override() {
  cat <<YAML
# Generated by bin/quick-install.sh on every run. Do not edit; changes are overwritten.
# Release: $VERSION from $SRC
services:
  carapamail:
YAML
  if [[ "$IMAGES" == prebuilt ]]; then
    printf '    image: %s\n' "$IMG_MAIL"
  else
    printf '    build:\n      context: %s\n' "$SRC"
  fi
  printf '    volumes:\n      - %s/prompts:/app/prompts:ro\n' "$SRC"
  printf '    networks: !override\n      - default\n'
  for net in ${JOIN_NETS[@]+"${JOIN_NETS[@]}"}; do printf '      - %s\n' "$net"; done
  if [[ "$DB" == postgres ]]; then
    printf '  postgres:\n'
    if [[ "$IMAGES" == prebuilt ]]; then
      printf '    image: %s\n' "$IMG_PG"
    else
      printf '    build:\n      context: %s/postgres\n' "$SRC"
    fi
  fi
  if [[ "$WEBMAIL" -eq 1 ]]; then
    printf '  snappymail:\n'
    if [[ "$IMAGES" == prebuilt ]]; then printf '    image: %s\n' "$IMG_WEBMAIL"; fi
    printf '    volumes:\n      - %s/webmail/entrypoint.sh:/webmail-entrypoint.sh:ro\n' "$SRC"
  fi
  if [[ ${#JOIN_NETS[@]} -gt 0 ]]; then
    printf 'networks:\n'
    for net in "${JOIN_NETS[@]}"; do printf '  %s:\n    external: true\n' "$net"; done
  fi
}
generate_override | write_file "$OVERRIDE_FILE"

STATE_PG_MAJOR=""
# Only a namespace that was chosen (flag or earlier state) sticks; the default is not recorded.
NAMESPACE_STATE=""
if [[ "$NAMESPACE_SET" -eq 1 ]]; then NAMESPACE_STATE="$NAMESPACE"; fi
if [[ "$DB" == postgres ]]; then STATE_PG_MAJOR="$PG_MAJOR"; fi
write_file "$STATE_FILE" <<STATE
DB=$DB
WEBMAIL=$WEBMAIL
PG_MAJOR=$STATE_PG_MAJOR
VERSION=$VERSION
NAMESPACE=$NAMESPACE_STATE
STATE

COMPOSE=(docker compose --project-directory "$DEPLOY_DIR" -p "$PROJECT" -f "$SRC/$COMPOSE_BASE")
if [[ "$WEBMAIL" -eq 1 ]]; then COMPOSE+=(-f "$SRC/$WEBMAIL_FILE"); fi
COMPOSE+=(-f "$OVERRIDE_FILE")
compose_string() { printf '%q ' "${COMPOSE[@]}" "$@"; }

# ── Pull / build and start ──────────────────────────────────────────────────
if [[ "$IMAGES" == prebuilt ]]; then
  log "Pulling images for CarapaMail $VERSION..."
  "${COMPOSE[@]}" pull
  UP_FLAGS=(--no-build)
else
  log "Building images from $SRC..."
  if [[ "$WEBMAIL" -eq 1 ]] && ! docker image inspect snappymail:latest >/dev/null 2>&1; then
    docker build -t snappymail:latest "$SRC/webmail"
  fi
  "${COMPOSE[@]}" build
  UP_FLAGS=()
fi

log "Starting CarapaMail..."
"${COMPOSE[@]}" up -d "${UP_FLAGS[@]}"

# ── Health ──────────────────────────────────────────────────────────────────
HTTP_PORT="$(env_get HTTP_PORT)"; HTTP_PORT="${HTTP_PORT:-3200}"
HEALTH_URL="http://127.0.0.1:${HTTP_PORT}/health"
HEALTH_TIMEOUT="${QUICK_INSTALL_HEALTH_TIMEOUT:-120}"

check_health() {
  if command -v curl >/dev/null 2>&1; then curl -fsS --max-time 3 "$HEALTH_URL" >/dev/null 2>&1
  elif command -v wget >/dev/null 2>&1; then wget -qO- -T 3 "$HEALTH_URL" >/dev/null 2>&1
  else
    local cid
    cid="$("${COMPOSE[@]}" ps -q carapamail 2>/dev/null | head -n 1)"
    [[ -n "$cid" && "$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null)" == healthy ]]
  fi
}

log "Waiting for $HEALTH_URL (up to ${HEALTH_TIMEOUT}s)..."
waited=0
until check_health; do
  if [[ "$waited" -ge "$HEALTH_TIMEOUT" ]]; then
    {
      echo "CarapaMail did not become healthy within ${HEALTH_TIMEOUT}s."
      printf 'Inspect it with:\n  %s\n' "$(compose_string logs --tail 100 carapamail)"
    } >&2
    exit 1
  fi
  sleep 2
  waited=$((waited + 2))
done

# ── Summary ─────────────────────────────────────────────────────────────────
PUBLISH_ADDR="$(env_get PUBLISH_ADDR)"; PUBLISH_ADDR="${PUBLISH_ADDR:-127.0.0.1}"
echo
VARIANT="$DB"
if [[ "$WEBMAIL" -eq 1 ]]; then VARIANT="$DB + webmail"; fi
echo "CarapaMail $VERSION is running ($VARIANT, images: $IMAGES)."
echo
echo "  Setup:        http://localhost:${HTTP_PORT}/setup"
echo "  Admin token:  $SECRETS_DIR/carapa_mail_token"
echo "  Config:       $ENV_FILE"
echo "  Secrets:      $SECRETS_DIR (files mode $SECRET_MODE$( [[ "$SECRET_MODE" == 644 ]] && echo ", directory 700: readable by the container's UID 1000, not by other host users" ))"
if [[ "$PUBLISH_ADDR" == 127.0.0.1 ]]; then
  echo "  Ports:        SMTP, IMAP and HTTP are published on 127.0.0.1 only (re-run with --lan to open them)."
else
  echo "  Ports:        published on $PUBLISH_ADDR. WARNING: $LAN_WARNING"
fi
if [[ ${#MISSING_NETS[@]} -gt 0 ]]; then
  echo "  Networks:     not joined to ${MISSING_NETS[*]} (CarapaBox is not installed); re-run after installing CarapaBox"
fi
if [[ "$WEBMAIL" -eq 1 ]]; then echo "  Webmail:      http://localhost:$(env_get WEBMAIL_PORT | sed 's/^$/8888/')"; fi
if [[ "$WANT_MCP" -eq 1 || "$(env_get MCP_ENABLED)" == true ]]; then
  echo "  MCP:          $(env_get MCP_PUBLIC_URL)"
fi
if [[ ! -s "$SECRETS_DIR/anthropic_api_key" ]]; then
  echo
  echo "No LLM key yet: AI filtering is off and only rules and the security scanners run."
  echo "To enable it, put your Anthropic API key in $SECRETS_DIR/anthropic_api_key,"
  echo "set AI_FEATURES_ENABLED=true in $ENV_FILE and re-run this installer."
fi
echo
echo "Logs:   $(compose_string logs -f carapamail)"
echo "Stop:   $(compose_string down)"
