#!/usr/bin/env bash
# Tag and optionally push the locally built CarapaMail images (from ./build.sh)
# to a registry namespace. Builds nothing, never logs in, never writes inside
# the repository and never changes the local source images.
#
# Usage: scripts/publish-images.sh --namespace <ns> [--push] [--latest] [--force]
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/publish-images.sh --namespace <ns> [--push] [--latest] [--force]

Without --push it is a dry run: it checks the local images and prints each
target reference with its architecture, and tags or pushes nothing.

  --namespace <ns>  Registry namespace, required ([a-z0-9][a-z0-9_-]*)
  --push            Tag and push
  --latest          Also push :latest for carapa-mail and carapa-mail-webmail
  --force           Push even when a versioned tag already exists in the registry
EOF
}

NAMESPACE="" PUSH=0 LATEST=0 FORCE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --namespace) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; NAMESPACE="$2"; shift 2 ;;
    --namespace=*) NAMESPACE="${1#--namespace=}"; shift ;;
    --push) PUSH=1; shift ;;
    --latest) LATEST=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! "$NAMESPACE" =~ ^[abcdefghijklmnopqrstuvwxyz0123456789][abcdefghijklmnopqrstuvwxyz0123456789_-]*$ ]]; then
  echo "Error: --namespace is required and must match [a-z0-9][a-z0-9_-]*" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(sed -nE 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$REPO_ROOT/package.json" | head -n 1)"
if [[ ! "$VERSION" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]]; then
  echo "Error: invalid version '$VERSION' in package.json" >&2
  exit 1
fi

# local image | target repository | target tag | gets :latest
IMAGES=(
  "carapamail:latest|carapa-mail|$VERSION|1"
  "snappymail:latest|carapa-mail-webmail|$VERSION|1"
  "carapamail-postgres:17|carapa-mail-postgres|$VERSION-pg17|0"
  "carapamail-postgres:18|carapa-mail-postgres|$VERSION-pg18|0"
)

for entry in "${IMAGES[@]}"; do
  IFS='|' read -r local _ _ _ <<<"$entry"
  docker image inspect "$local" >/dev/null 2>&1 || { echo "Error: local image $local not found; run ./build.sh" >&2; exit 1; }
done

# An image built before the version bump carries the old label.
label="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' carapamail:latest)"
if [[ "$label" != "$VERSION" ]]; then
  echo "Error: carapamail:latest is labelled '$label', package.json says '$VERSION'; rebuild with ./build.sh" >&2
  exit 1
fi

printf '%-26s %-52s %s\n' "LOCAL IMAGE" "TARGET REFERENCE" "ARCH"
for entry in "${IMAGES[@]}"; do
  IFS='|' read -r local repo tag _ <<<"$entry"
  arch="$(docker image inspect --format '{{.Architecture}}' "$local")"
  printf '%-26s %-52s %s\n' "$local" "$NAMESPACE/$repo:$tag" "$arch"
done

if [[ "$PUSH" -eq 0 ]]; then
  echo
  echo "Dry run (pass --push to tag and push)"
  exit 0
fi

if [[ "$FORCE" -eq 0 ]]; then
  for entry in "${IMAGES[@]}"; do
    IFS='|' read -r _ repo tag _ <<<"$entry"
    if docker manifest inspect "$NAMESPACE/$repo:$tag" >/dev/null 2>&1; then
      echo "Error: $NAMESPACE/$repo:$tag already exists in the registry (use --force to overwrite)" >&2
      exit 1
    fi
  done
fi

pushed=()
for entry in "${IMAGES[@]}"; do
  IFS='|' read -r local repo tag latest <<<"$entry"
  refs=("$NAMESPACE/$repo:$tag")
  [[ "$LATEST" -eq 1 && "$latest" -eq 1 ]] && refs+=("$NAMESPACE/$repo:latest")
  for ref in "${refs[@]}"; do
    docker tag "$local" "$ref"
    docker push "$ref"
    pushed+=("$ref")
  done
done

echo
echo "Pushed images:"
for ref in "${pushed[@]}"; do
  digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" | grep -m1 "^${ref%:*}@" | sed 's/.*@//')"
  printf '  %-52s %s\n' "$ref" "$digest"
done
