#!/bin/sh
# Worktree setup for CarapaMail. Same result for WT_ACTION add | reuse | reset.
# Gives the worktree working dependencies and its own empty store/.
# Never reads, links or copies the main checkout's store/ or .env* files.
set -eu

wt="${WT_PATH:-$PWD}"
cd "$wt"

# Main checkout: first worktree that is not under .worktrees/.
main=$(git worktree list --porcelain | while IFS= read -r line; do
  case "$line" in
    "worktree "*)
      p=${line#worktree }
      case "$p" in
        */.worktrees/*) ;;
        *) printf '%s\n' "$p"; break ;;
      esac
      ;;
  esac
done)

if [ -z "$main" ] || [ ! -d "$main" ]; then
  echo "worktree-setup: cannot find the main checkout via 'git worktree list'" >&2
  exit 1
fi

if [ "$main" = "$(pwd -P)" ]; then
  echo "worktree-setup: $wt is the main checkout, nothing to set up" >&2
  exit 1
fi

if [ -d "$main/node_modules" ] && cmp -s "$main/bun.lock" bun.lock; then
  # Lockfiles identical: share the main checkout's dependencies.
  if [ -L node_modules ]; then rm -f node_modules; else rm -rf node_modules; fi
  ln -sfn "$main/node_modules" node_modules
elif command -v bun >/dev/null 2>&1; then
  # Lockfile differs (or main has no node_modules): install locally.
  if [ -L node_modules ]; then rm -f node_modules; fi
  bun install --frozen-lockfile
else
  echo "worktree-setup: bun not found, skipping dependency setup" >&2
fi

# The worktree gets its own empty store (database, encryption key).
mkdir -p store

echo "worktree-setup: ok ($wt)"
