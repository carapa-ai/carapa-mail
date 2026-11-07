#!/bin/sh
# Worktree teardown for CarapaMail: removes only what setup linked.
# The worktree's own store/ goes with the worktree.
set -eu

wt="${WT_PATH:-$PWD}"
cd "$wt"

# Only a symlink (shared with the main checkout); a real dir is the worktree's own.
if [ -L node_modules ]; then
  rm -f node_modules
fi

echo "worktree-teardown: ok ($wt)"
