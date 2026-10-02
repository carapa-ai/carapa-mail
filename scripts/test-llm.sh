#!/usr/bin/env bash
# Usage:
#   bun run test:llm        → run all language evals (always the Anthropic LLM backend)
#   bun run test:llm -de    → run German eval only
#   bun run test:llm -fr    → run French eval only
#   EVAL_CONCURRENCY=8 bun run test:llm -de  → run cases 8 at a time (faster on slow backends)
#
# Always forces the LLM path, regardless of AI_FILTER_BACKEND in .env / environment.
# Use `bun run test:jev [-lang]` for the JEV (Laya) backend instead.

LANG_SUFFIX="${1:-*}"
PATTERN="src/agent/filter.eval${LANG_SUFFIX}.test.ts"

export TEST_LLM=true
# EVAL_CONCURRENCY=N runs the eval cases N at a time (the filter's own queue must allow it too).
if [ -n "$EVAL_CONCURRENCY" ]; then export MAX_PARALLEL_AI_CALLS="$EVAL_CONCURRENCY"; fi
export AI_FILTER_BACKEND=anthropic
bun run scripts/check-filter-backend.ts || exit 1
exec bun test $PATTERN
