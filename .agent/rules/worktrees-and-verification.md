---
trigger: always_on
description: How to verify changes in a card worktree and what a worktree shares with the main checkout.
---

# Worktrees and verification

- Verify with `bun run typecheck` and `bun test` (no LLM calls). Run `bun test:llm`, `bun test:jev` and `bun test:integration` only when the card asks; they need external services.
- `.agent/worktree-setup.sh` makes `node_modules` a symlink to the main checkout's when the `bun.lock` files are identical. A card that changes `package.json` or `bun.lock` must delete the link (`rm node_modules`) and run `bun install` locally, never install into the linked folder.
- Never shared: `store/` (SQLite database, `.encryption-key`) and `.env*`. Each worktree has its own empty `store/`. Never read or copy the main checkout's. Tests use mocks, no real accounts or servers.
- Third-party APIs (imapflow, nodemailer, mailparser, MCP SDK): versions are pinned in `bun.lock`; read sources and types under `node_modules/<pkg>`.
