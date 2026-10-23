# CarapaMail

AI-powered SMTP + IMAP proxy for comprehensive email filtering, security scanning, and sanitization.

## What this is

An email proxy tailored for both human users and embedded LLM agents. It features a robust, multi-layered security pipeline:
1. **Traditional Security Layer** — Analyzes attachments, checks anti-virus, scans URLs, checks sender authenticity (SPF/DKIM/DMARC), and detects data/secret leaks.
2. **AI Semantic Filtering** — Uses an embedded LLM agent to make higher-level judgements about spam, phishing, and context.
3. **Agent Protection** — Strips out PII, neutralizes tracking pixels, and sanitizes prompt injection attempts via the IMAP proxy.

## Architecture

- **SMTP proxy** (`src/smtp/`): Accepts mail on port `SMTP_PORT` (default 2525), inspects outbound emails via LLM prompts, relays or quarantines them.
- **IMAP proxy** (`src/imap/`): TCP proxy on port `IMAP_PROXY_PORT` (default 1993), intercepts FETCH responses for reactive, on-the-fly AI filtering and body sanitization (tracking pixels, prompt injections).
- **Inbound scanner** (`src/inbound-scanner.ts`): Background IMAP IDLE + poll loop that proactively processes new incoming mail, running security modules and the AI-filter. Moves spam out of the inbox and updates the cache.
- **Security Scanners** (`src/email/`): Synchronous and asynchronous scanners that run before the LLM, including:
  - Antivirus (`av-scanner.ts`) relying on external binaries (e.g. ClamAV).
  - Attachment risk analysis (`attachment-scanner.ts`).
  - Authenticity validation (`authenticity.ts`).
  - Data Loss Prevention / Secrets (`dlp-scanner.ts` / `secret-scanner.ts`).
  - URL scanning (`url-scanner.ts`) and PII redaction (`redactor.ts`).
- **AI Agent Filter** (`src/agent/`): Executes LLM prompts for nuanced filtering decisions based on different contexts.
- **MCP Server** (`src/mcp/`): Exposes safe email tools to external AI agents via the Model Context Protocol (giving agents an on-demand, strictly sanitized path).
- **Admin API** (`src/http/`): REST API on port `HTTP_PORT` (default 3200) for quarantine management, multi-account setup, and statistics.
- **Database Layer** (`src/db/`): An abstracted database layer supporting both `postgres` and `sqlite` based on the `DB_TYPE` env variable, storing accounts, quarantine, audit logs, rules, and scan cache.

## Multi-Account Setup

CarapaMail supports maintaining multiple accounts (IMAP/SMTP credentials) simultaneously. 
Credentials, routing profiles, custom AI prompts, and feature flags (inbound vs outbound scanning) are stored per account in the `accounts` table within the database, configured initially via the Setup UI.

## Three-Prompt Filtering Architecture

The logic defines 3 distinct AI filtering contexts, each with its own system prompt:

| Prompt file | Context | Code path |
|-------------|---------|-----------|
| `prompts/outbound-filter.md` | Outbound SMTP | `src/smtp/handler.ts` → `inspectEmail(summary)` |
| `prompts/inbound-filter.md` | Inbound for humans | `src/imap/interceptor.ts`, `src/inbound-scanner.ts` |
| `prompts/inbound-agent-filter.md` | Inbound for AI agents | `src/mcp/tools.ts` (`carapamail_read_email`) |

**Why separate inbound prompts?** AI agents executing autonomous tasks are vulnerable to prompt injection, whereas humans might just want fewer newsletters. The agent prompt (`inbound-agent`) is stricter:
- Rejects prompt injection with high confidence.
- Allows marketing/newsletters with a content warning; relevance alone is never a blocker.
- Flags potential data exfiltration vectors.

*(Accounts can also override these defaults with their own custom system prompts.)*

## Optional JEV filter backend

`AI_FILTER_BACKEND=jev` (default `anthropic`) swaps the Anthropic LLM filter for a self-hosted JEV protocol server (`src/agent/jev-filter.ts`) — locally [Laya](https://github.com/NandhaKishorM/laya), the implementation of the protocol: one `POST ${JEV_URL}/v1/systemone` per chunk answers fixed `noul` threat questions plus an `action` choice — no token cost, no JSON parsing.

- Env: `JEV_URL` (required, e.g. `http://api-relay:8080/laya`), `JEV_API_KEY` (optional bearer),  `JEV_REDACT_PII` (default `true`; set `false` to skip PII/secret redaction for a truly local server), `JEV_ENDPOINT` (default `/v1/systemone`), `JEV_MODEL` (Laya: `auto`|`english`|`multilingual`…; the official TypeSafe API **requires** a model, e.g. `jev-latest` or a pinned `jev-1.13.0` — `auto` omits the field and gets a 422), `JEV_CATEGORY_THRESHOLD` (0.5), `JEV_REJECT_THRESHOLD` (0.85), `JEV_CHUNK_TOKENS` (350).
- Mapping: noul p ≥ category threshold → category; threat p ≥ reject threshold → floor `reject`, ≥ category threshold → floor `quarantine`; reason is a synthesized template. `spam`/bulk never triggers the floor (content policy still applies).
- The LLM header-audit pass is skipped (signals are already deterministic in `buildMeta()`); `move_to` is not produced.
- Limitation: per-account custom prompts are ignored (one-time warning). `checkModelConnection` does not probe the server (hosted JEV has no health endpoint); it only checks `JEV_URL` is set.
- Backends: local Laya (`JEV_URL=http://api-relay:8080/laya`, no key) or the official TypeSafe API (`https://api.typesafe.ai`, `POST /v1/systemone`, bearer key, `JEV_MODEL=jev-latest`; locally reached via the relay's `/jev` route, which injects the key). Both speak the same wire format. The cloud path sends email content off-box, so keep `JEV_REDACT_PII=true`.
- Evals: `bun test:jev [-de|-fr|-es|-ro]` (forces the JEV backend) and `bun test:llm [-lang]` (forces Anthropic). Both run a preflight first (`scripts/check-filter-backend.ts`) and abort immediately if the backend is unreachable or rejects a request (bad key, no credits, wrong model/endpoint). For JEV the preflight sends one tiny real request, since there is no health probe. The scorecard shows total time. `EVAL_CONCURRENCY=8 bun test:jev -de` runs the cases 8 at a time (also raises `MAX_PARALLEL_AI_CALLS` to match) — about 1.3 s instead of 9 s against the official API.

## Database Details

The application abstracts DB interactions (mutations in `src/db/index.ts`) through `DbAdapter`.
- **Postgres mode** defaults to connection via `DATABASE_URL`.
- **SQLite mode** puts the DB file in `store/carapamail.db`.

## Commands

- `bun run dev` — run with watch mode
- `bun run start` — run in production
- `bun run typecheck` — TypeScript check
- `bun test` — run standard unit tests without hitting LLM endpoints
- `bun test:llm` — run tests that engage the LLM API
- `bun test:integration` — run integration tests (e.g., AV scanner tests) requiring specific setups

## Key env vars

Configured systematically in `src/config.ts`.
- **Database**: `DB_TYPE` (`sqlite` or `postgres`), `DATABASE_URL`
- **Application Ports**: `SMTP_PORT`, `IMAP_PROXY_PORT`, `HTTP_PORT`, `MCP_PORT`
- **AI Details**: `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_MODEL`, `FILTER_THINKING` (`auto`|`disabled`|`default` — whether to send `thinking: disabled`; `auto` = only on anthropic.com; use `disabled` for local/proxy backends that default to extended thinking), `MAX_PARALLEL_AI_CALLS` (default 1 = serial; raise for cloud backends)
- **Filtering Thresholds**: `FILTER_CONFIDENCE_THRESHOLD`, `AGENT_CHUNK_TOKENS`
- **Security Binaries**: `AV_COMMAND` (e.g., `"clamscan --no-summary -"`)
- **Toggles**: `AUTO_QUARANTINE` (false for log-only), `INBOUND_SCAN`, `MCP_ENABLED`, `DKIM_VERIFY`, `PII_REDACTION`, `STRIP_REMOTE_IMAGES`
- **Language filter**: `INBOUND_ALLOWED_SCRIPTS` (comma list of Unicode script names, e.g. `Latin`; empty = off), `INBOUND_FOREIGN_SCRIPT_SHARE` (default 0.3). Deterministic check in `inspectEmail()` (`src/email/script-filter.ts`) for the human `inbound` context only: mail whose subject or text is mostly in another script is quarantined (`foreign_language`) before any AI call. Rules and whitelisted senders still bypass it.
- **Attachment downloads**: `ATTACHMENT_LINK_TTL_MS` (link expiry, default 15 min). The link *host* is not configured here — see below.

## Attachment downloads (MCP)

`carapamail_download_attachment` (in `src/mcp/tools.ts`) lets agents fetch attachment bytes, which `carapamail_read_email` exposes only as metadata. It runs the **same inbound security gate** as `read_email` (shared `gateInboundMessage()` helper) and refuses attachments flagged by the attachment scanner. On success it issues a short-lived token (random, stored sha256-hashed in `attachment_download_tokens`) and returns `{ url, filename, content_type, size, expires_at }`.

**The download route `GET /attachments/<token>` is served on the MCP port** (`src/mcp/server.ts`), alongside `/mcp`, so it rides the *same ingress every consumer already uses* to reach the MCP server. The same handler is also mounted on the HTTP admin server (`src/http/routes.ts`) for direct local/admin access. The token in the URL is the only credential (no `Authorization` header). Redeeming re-fetches the message and decodes the attachment via `simpleParser` (`src/mcp/attachment-link.ts`, shared `streamAttachment()`).

**Link host resolution (the tricky part).** The same carapa-mail process serves three consumer classes over three network paths, and it cannot infer which is calling (the api-relay rewrites `Host` to the upstream). So the *ingress declares* the base via the `x-carapamail-public-base` header, resolved per-request by `resolveAttachmentBase()`:
- **carapa-box sandboxes** reach carapa-mail only through the api-relay (`http://api-relay:8080/carapa-mail/mcp`); the relay injects `x-carapamail-public-base: http://api-relay:8080/carapa-mail` (see `egress-proxy/api-relay.mjs` `buildHeaders`), so links resolve to `…/carapa-mail/attachments/<token>` and ride the relay back.
- **carapa-board directLLM** connects directly (`CARAPA_MAIL_MCP_URL`) and injects `x-carapamail-public-base: <CARAPA_MAIL_MCP_URL minus /mcp>`, so links resolve to a carapa-mail host the board can fetch server-side. The board overrides the `carapamail_download_attachment` tool: it downloads the bytes and re-hosts them under its own `/uploads/<folder>/...` (browser-reachable), since the carapa-mail host isn't reachable from the user's browser.
- **External consumers** on a public MCP ingress fall back to `MCP_PUBLIC_URL` (with any `/mcp` suffix stripped), then `PUBLIC_HOSTNAME`, then the request `Host`.

## Code conventions

- **Runtime**: Bun (TypeScript, no build step).
- **Architecture**: Keep route handlers thin (`src/http/`), keep logic in domain modules (`src/email/`, `src/imap/`).
- **Dependencies**: Uses `imapflow` for upstream connection and standard `nodemailer` for outgoing relaying. 

## Key code locations

- **Bootstrap**: `src/index.ts` (Graceful shutdowns, database init, service startup).
- **Filter logic**: `src/agent/filter.ts` (`inspectEmail()`) and `prompts/*.md`.
- **Security Checkers**: `src/email/` (av-scanner, attachment-scanner, url-scanner, dlp-scanner, redactor).
- **IMAP proxy**: `src/imap/proxy.ts` (connection pooling, capabilities spoofing) and `src/imap/interceptor.ts` (async rewriting/filtering of FETCH literals).
- **Body sanitizer**: `src/imap/sanitizer.ts` (offline regex-based stripping logic).
- **SMTP logic**: `src/smtp/handler.ts` (transaction handling and outbound filtering).
- **Inbound background scanner**: `src/inbound-scanner.ts` (idle processing without intercepting on read).
- **MCP tools**: `src/mcp/tools.ts` (on-demand agent filtering and folder operations).
