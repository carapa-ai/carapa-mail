#!/usr/bin/env bash
# Tag and optionally push the locally built CarapaMail images (from ./build.sh)
# to a registry namespace, together with the carapa-mail-deploy bundle image
# (compose files, prompts and bin/quick-install.sh from the release tag). Never
# logs in, never writes inside the repository and never changes the local source
# images. The only thing it builds is the bundle image, from `git archive`.
#
# Usage: scripts/publish-images.sh --namespace <ns> [--push] [--latest] [--force]
#                                  [--ref <git-ref>] [--bundle-only]
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/publish-images.sh --namespace <ns> [--push] [--latest] [--force]
                                 [--ref <git-ref>] [--bundle-only]

Without --push it is a dry run: it checks the local images and prints each
target reference with its architecture, and tags or pushes nothing.

  --namespace <ns>  Registry namespace, required ([a-z0-9][a-z0-9_-]*)
  --push            Tag and push
  --latest          Also push :latest for carapa-mail and carapa-mail-webmail
                    (never for carapa-mail-deploy)
  --force           Push even when a versioned tag already exists in the registry
  --ref <git-ref>   Release ref the carapa-mail-deploy bundle is built from
                    (default: v<version from package.json>); its package.json
                    version must match
  --bundle-only     Only build <ns>/carapa-mail-deploy:<version> locally (no
                    other image needed); with --push also push it
EOF
}

NAMESPACE="" PUSH=0 LATEST=0 FORCE=0 REF="" BUNDLE_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --namespace) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; NAMESPACE="$2"; shift 2 ;;
    --namespace=*) NAMESPACE="${1#--namespace=}"; shift ;;
    --push) PUSH=1; shift ;;
    --latest) LATEST=1; shift ;;
    --force) FORCE=1; shift ;;
    --ref) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; REF="$2"; shift 2 ;;
    --ref=*) REF="${1#--ref=}"; shift ;;
    --bundle-only) BUNDLE_ONLY=1; shift ;;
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
  "carapamail-postgres:18|carapa-mail-postgres|$VERSION-pg18|0"
)
DEPLOY_REF="$NAMESPACE/carapa-mail-deploy:$VERSION"

# The deploy bundle is built from the release ref, not from the working tree.
REF="${REF:-v$VERSION}"
COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "$REF^{commit}" || true)"
if [[ -z "$COMMIT" ]]; then
  echo "Error: git ref '$REF' not found; tag the release first or pass --ref" >&2
  exit 1
fi
REF_VERSION="$(git -C "$REPO_ROOT" show "$COMMIT:package.json" | sed -nE 's/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' | head -n 1)"
if [[ "$REF_VERSION" != "$VERSION" ]]; then
  echo "Error: $REF has package.json version '$REF_VERSION', the working tree says '$VERSION'" >&2
  exit 1
fi

# Explicit allow-list: nothing else from the repository goes into the bundle.
BUNDLE_FILES=(
  docker-compose.yml
  docker-compose.webmail.yml
  docker-compose.postgres18.yml
  .env.example
  LICENSE
  prompts
  webmail/entrypoint.sh
  webmail/LICENSE-snappymail
  postgres/COPYRIGHT
  bin/quick-install.sh
)

bundle_archive() {
  git -C "$REPO_ROOT" archive --format=tar "$COMMIT" -- "${BUNDLE_FILES[@]}"
}
bundle_archive | tar -t >/dev/null || { echo "Error: $REF lacks a bundle file (see BUNDLE_FILES in this script)" >&2; exit 1; }

build_deploy_image() {
  local tmp
  tmp="$(mktemp -d)"
  mkdir -p "$tmp/bundle"
  bundle_archive | tar -x -C "$tmp/bundle"
  printf '{"name":"carapa-mail","version":"%s","git_commit":"%s","images":{"carapa-mail":"%s","carapa-mail-webmail":"%s","carapa-mail-postgres":"%s"}}\n' \
    "$VERSION" "$COMMIT" "$VERSION" "$VERSION" "$VERSION-pg18" > "$tmp/bundle/MANIFEST.json"
  printf 'FROM scratch\nLABEL org.opencontainers.image.title="carapa-mail-deploy" org.opencontainers.image.version="%s" org.opencontainers.image.revision="%s"\nCOPY bundle/ /bundle/\n' \
    "$VERSION" "$COMMIT" > "$tmp/Dockerfile"
  docker build -t "$DEPLOY_REF" "$tmp"
  rm -rf "$tmp"
}

if [[ "$BUNDLE_ONLY" -eq 1 ]]; then
  if [[ "$PUSH" -eq 1 && "$FORCE" -eq 0 ]] && docker manifest inspect "$DEPLOY_REF" >/dev/null 2>&1; then
    echo "Error: $DEPLOY_REF already exists in the registry (use --force to overwrite)" >&2
    exit 1
  fi
  build_deploy_image
  echo "Built $DEPLOY_REF from $REF ($COMMIT)"
  if [[ "$PUSH" -eq 1 ]]; then docker push "$DEPLOY_REF"; fi
  exit 0
fi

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
printf '%-26s %-52s %s\n' "(bundle from $REF)" "$DEPLOY_REF" "-"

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
  if docker manifest inspect "$DEPLOY_REF" >/dev/null 2>&1; then
    echo "Error: $DEPLOY_REF already exists in the registry (use --force to overwrite)" >&2
    exit 1
  fi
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

build_deploy_image
docker push "$DEPLOY_REF"
pushed+=("$DEPLOY_REF")

echo
echo "Pushed images:"
for ref in "${pushed[@]}"; do
  digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" | grep -m1 "^${ref%:*}@" | sed 's/.*@//')"
  printf '  %-52s %s\n' "$ref" "$digest"
done
