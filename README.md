# CarapaMail

AI-powered SMTP + IMAP proxy that filters and sanitizes email using LLMs.

**[Documentation](https://mail.carapa.ai/docs)** | **[Website](https://carapa.ai)**

CarapaMail is a **passive guard** — it sits between your mail server and everything that reads email (humans and AI agents alike). It does not reply to emails or execute autonomous tasks on your behalf.
Its only job is to classify, block, sanitize, and route messages (e.g. to Quarantine or Spam) so that downstream consumers (your mail client, your AI agents) never see unfiltered content.

**For humans** — blocks spam, phishing, and malware before it reaches your inbox.

**For AI agents** — strips prompt injections, redacts PII, and quarantines suspicious content.
Agents that read email through CarapaMail's MCP tools get clean, safe data without needing their own filtering logic.

**Lite Mode** — Run without an AI model by setting `AI_FEATURES_ENABLED=false`. Useful for basic mail security (tracking pixel removal, HTML sanitization, and manual rules) without an LLM backend.

## How it works

```
Mail Client                       Upstream Server
     │                                  │
     ├─ SMTP ─→ [LLM] ─→ relay/reject/quarantine
     │                                  │
     └─ IMAP ←─ [sanitize] ←─ FETCH responses
        ↕ STARTTLS                      │
                       [scanner] ─→ IDLE/poll INBOX
                                 ─→ inspect new mail
                                 ─→ move spam to Spam
```

**Outbound SMTP proxy** accepts outgoing mail, sends a compact summary to the LLM for classification, then either relays, rejects, or quarantines the message.

### Inbound: two-layer protection

Inbound email is protected by two independent mechanisms that complement each other:

**Layer 1 — Background scanner** (`inbound-scanner.ts`): a persistent process that connects directly to the upstream IMAP server and proactively scans new messages.

- Maintains a long-lived IMAP connection using IDLE (instant notification) with a polling fallback
- Tracks the last processed UID per folder so it only scans new arrivals
- On first startup, sets the current highest UID as baseline — existing mail is not retroactively scanned
- Per message: checks user-defined rules first (instant, no AI call), then runs the AI filter if `AUTO_QUARANTINE` is on
- **Takes action on the mailbox** — moves spam/phishing to Spam, optionally routes passed messages to AI-suggested folders (e.g. "Receipts", "Work")
- Creates folders automatically if the move target doesn't exist yet
- Records every scan result in the `message_scans` DB table for the interceptor to use

**Layer 2 — IMAP proxy interceptor** (`imap/interceptor.ts`): a transparent filter that sits between the email client and the upstream server, intercepting FETCH responses as they stream through.

- Parses raw IMAP wire protocol, buffering `BODY[]`/`RFC822` literals as they arrive
- On each literal: checks the DB scan cache first (populated by the scanner) — if already scanned and rejected, replaces the body with a `[EMAIL BLOCKED]` warning
- If not yet cached (scanner hasn't reached it, was down, or race condition): runs the full filter pipeline inline before returning the response
- Rewrites the IMAP literal byte count `{N}` when content changes size
- **Always sanitizes** passed messages — strips tracking pixels, hidden content, dangerous HTML tags (script, iframe, object, embed, form), event handlers, zero-width characters, and prompt injection patterns regardless of filter decision
- **Never moves messages** — only modifies content in-flight; the original stays on the server
- Oversized literals (>50 MB) skip sanitization to prevent OOM

| | Scanner | Interceptor |
|---|---|---|
| When | Background, continuously | On every IMAP FETCH |
| Action on spam | Moves to Spam folder | Replaces body with warning |
| Caches results | Writes to DB | Reads from DB (+ writes on cache miss) |
| Sanitizes body | No | Yes (tracking, XSS, injection, PII) |
| Catches missed mail | No (new UIDs only) | Yes (any fetched message) |

The scanner is the first line of defense — it catches spam before the client polls. The interceptor is the safety net — if a message wasn't scanned yet, it filters on read. Together they ensure no unfiltered email reaches the client.

## Requirements

### Host Setup (Bun)
- **Bun Runtime**: v1.1.0 or higher
- **OpenSSL**: Required for auto-generating TLS certificates (STARTTLS).
- **OS**: Linux, macOS, or Windows (v1.1+).

### Container (Docker)
- **Docker Engine**: v20.10.x+
- **Docker Compose**: v2.0+

## Quick start

```bash
# Install dependencies
bun install

# Run
bun run dev
```

CarapaMail works with **Anthropic Claude** or any **local model** (Ollama, vLLM, LM Studio, llama.cpp).

**Cloud (Anthropic Claude):**
```bash
echo 'ANTHROPIC_AUTH_TOKEN=sk-ant-...' > .env
```

**Local model — no API key needed, data stays on your machine:**
```bash
echo 'ANTHROPIC_BASE_URL=http://localhost:11434/v1' > .env
echo 'ANTHROPIC_MODEL=qwen2.5:14b' >> .env
```

Open **http://localhost:3200/setup** to manage accounts. Then point your mail client at:
- **SMTP:** `localhost:2525` (authenticate with your email + CarapaMail password)
- **IMAP:** `localhost:1993` (authenticate with your email + CarapaMail password)

Multiple accounts are supported — CarapaMail routes to the correct upstream based on which account you authenticate as.

## Testing

CarapaMail uses [Bun's native test runner](https://bun.sh/docs/test/runner). Tests are divided into two categories to prevent accidental API costs and long wait times during development:

### 1. Code Tests
Standard unit and integration tests that verify application logic, parsing, and infrastructure. These are fast and use mocks for LLM calls.

```bash
# Run all core code tests
bun test
```

### 2. AI Filter Evaluations
A comprehensive benchmarking suite that evaluates the AI filter's accuracy against realistic datasets (spam, phishing, prompt injection, etc.) across multiple languages. These tests make real API calls to your configured backend, and print a scorecard with accuracy per category and the total time.

```bash
# Anthropic/LLM backend (always, regardless of AI_FILTER_BACKEND)
bun run test:llm            # all languages
bun run test:llm -de        # one language (de, es, fr, ro; no suffix = English)

# JEV backend (always, regardless of AI_FILTER_BACKEND)
JEV_URL=https://api.typesafe.ai JEV_MODEL=jev-latest bun run test:jev -de

# Run the cases 8 at a time (much faster against slow cloud backends)
EVAL_CONCURRENCY=8 bun run test:jev -de
```

Before any case runs, a preflight check aborts the run immediately if the backend is unreachable or rejects a request (unknown model → 404, bad key → 401, no credits → 402, missing `JEV_MODEL` → 422). For JEV this is one tiny real request, since there is no health endpoint.

The evaluation suite is skipped by the standard `bun test` command unless `TEST_LLM=true` is set (the scripts above set it), and when neither `ANTHROPIC_AUTH_TOKEN` (LLM) nor `JEV_URL` (JEV) is configured.

## Setup UI

The setup UI at `/setup` is how users and admins manage accounts and configure filtering.

### Authentication

The UI supports three access modes:

- **Admin** — authenticates with the `CARAPA_MAIL_TOKEN` bearer token. Can see, create, edit, and delete all accounts.
- **User** — authenticates with their email + CarapaMail password. Can edit and delete only their own account (including all settings, permissions, and prompts).
- **Guest** — when `ALLOW_SIGNUP=true` and an API token is set, unauthenticated visitors can create a new account directly. After signup, they're automatically logged in as a user.

### Account settings

Each account card shows IMAP/SMTP server info, permission badges, and action buttons. The **Edit** modal lets you configure:

- **Email address** and **CarapaMail password** — credentials for mail client authentication
- **IMAP / SMTP** — upstream server host, port, username, and password (encrypted at rest)
- **Security** — STARTTLS, TLS, or None for the SMTP connection; **Strict TLS** toggle for upstream certificate verification
- **Permissions** — toggle Inbound (IMAP scanning), Outbound (SMTP relay), MCP read, MCP send, MCP delete, and MCP: save drafts independently (send, delete and drafts are off by default; draft permission is separate from send)
- **MCP Token** — generate or set a bearer token for MCP client access
- **Webhook** — optional URL that receives a [JSON event](#webhooks) for each new inbound mail that passed the filter, plus a write-only bearer token (stored encrypted, never shown again; tick *Remove token* to clear it). Requires `WEBHOOK_ALLOWED_HOSTS`; an empty URL turns the webhook off

**Test Connection** checks connectivity to the upstream IMAP and SMTP servers, but only tests services that are currently enabled for the account.

After login, users see a **mail client settings** card with the hostname and ports to configure in their email client.

### Custom filter prompts

The **Prompts** button opens a separate modal with tabs for the three filter contexts (Inbound, Outbound, Agent). Each tab offers three modes:

| Mode | Behavior |
|------|----------|
| **Default** | Uses the system prompt from `prompts/`. The textarea is disabled — any saved text is preserved but not used. |
| **Append** | Uses the system prompt with your custom text appended after it. Useful for adding account-specific rules without losing the base filtering. |
| **Replace** | Uses only your custom text, completely replacing the system prompt. |

Custom prompt text is stored per-account in the database and survives mode changes — switching to Default doesn't delete your text.

## Configuration

Accounts are managed through the setup UI at `/setup` (or via the `/api/accounts` REST API). Environment variables control proxy behavior:

| Variable | Default | Description |
|----------|---------|-------------|
| `SMTP_PORT` | `2525` | Local SMTP proxy port |
| `IMAP_PROXY_PORT` | `1993` | Local IMAP proxy port |
| `HTTP_PORT` | `3200` | Admin UI + API port |
| `BIND_HOST` | `127.0.0.1` | Address to bind SMTP, IMAP, and HTTP servers to. Set to `0.0.0.0` to accept connections from the local network |
| `ALLOW_INSECURE_AUTH` | `false` | `true` = allow SMTP and IMAP authentication without TLS. **Note:** enabling this disables STARTTLS/TLS on SMTP (library limitation). Only use on trusted networks (LAN) |
| `AI_FEATURES_ENABLED` | `true` | Master toggle for all AI filtering. If `false`, all AI logic is bypassed (lite/non-AI mode) |
| `AI_FILTER_BACKEND` | `anthropic` | `anthropic` = LLM filter (below), `jev` = typed-decision [JEV](#jev-backend) server (local Laya or the official TypeSafe API) |
| `ANTHROPIC_AUTH_TOKEN` | — | LLM API key (required for the `anthropic` backend) |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | API base URL. Override to use a local proxy or alternative endpoint |
| `ANTHROPIC_MODEL` | `claude-haiku-4-5-20251001` | Model for filtering. Haiku is recommended for low latency and cost |
| `CARAPA_MAIL_ENCRYPTION_KEY` | (auto-generated) | 32-byte hex key for AES-256-GCM password encryption. Wins over everything else. If not set, the `carapa_mail_encryption_key` Docker secret is used when `store/.encryption-key` does not exist yet; otherwise `store/.encryption-key`; otherwise a key is generated there (mode 0600). See [Secrets](#secrets-all-database-variants). **Back this up** — if lost, all stored passwords are unrecoverable |
| `DRAFTS_FOLDER` | `Drafts` | Folder `carapamail_save_draft` uses when the account has no `\Drafts` special-use folder; created if missing |
| `FILTER_THINKING` | `auto` | Whether the filter sends `thinking: disabled` to the LLM. `auto` = only on anthropic.com; `disabled` = always (use for local/proxy backends that default to extended thinking and are slow); `default` = never |
| `FILTER_CONFIDENCE_THRESHOLD` | `0.7` | Below this confidence score, quarantine instead of hard-reject |
| `FILTER_TIMEOUT` | `30000` | AI API call timeout (ms). Local models need more time than cloud APIs |
| `MAX_PARALLEL_AI_CALLS` | `1` | Max concurrent AI requests. `1` = serial (safe for local models like Ollama/llama.cpp). Increase (e.g. `8`) for cloud APIs — each cloud call has ~0.3–0.9 s of fixed latency |
| `JEV_URL` | — | JEV server base URL (required for `AI_FILTER_BACKEND=jev`), e.g. `http://localhost:8000` (Laya) or `https://api.typesafe.ai` |
| `JEV_API_KEY` | — | Bearer token for the JEV server (optional; omit when a proxy/relay injects it) |
| `JEV_MODEL` | `auto` | Laya: `auto`, `english`, `multilingual`. The official TypeSafe API **requires** a model, e.g. `jev-latest` or a pinned `jev-1.13.0` (`auto` omits the field → HTTP 422) |
| `JEV_ENDPOINT` | `/v1/systemone` | Decision path appended to `JEV_URL` |
| `JEV_REDACT_PII` | `true` | Redact PII/secrets before sending to JEV. Keep `true` for any cloud server; set `false` only for a truly local one |
| `JEV_CATEGORY_THRESHOLD` | `0.5` | Probability at which a threat category is reported (and the verdict is floored to quarantine) |
| `JEV_REQUIRE_SIGNAL_FOR_QUARANTINE` | `true` | A model `quarantine` choice with no threat probe (phishing, scam, malware, prompt injection, …) at or above `JEV_CATEGORY_THRESHOLD` is downgraded to `pass`; `unsolicited_bulk` does not count as a signal. Set `false` to quarantine on the model's choice alone. A `reject` choice is unaffected |
| `JEV_REJECT_THRESHOLD` | `0.85` | Probability at which a threat forces `reject` |
| `JEV_CHUNK_TOKENS` | `350` | Chunk size for JEV requests (smaller than the LLM backend for Laya's small context; hosted models accept much more) |
| `AGENT_CHUNK_TOKENS` | `0` | If > 0, large emails are split into chunks of ~N tokens for independent analysis (e.g. `4000`) |
| `AI_FAIL_ACTION` | `reject` | Action if AI call fails. `reject` (block, default), `passthrough` (allow), or `quarantine` (move to Spam) |
| `AUTO_QUARANTINE` | `true` | `false` = log-only passthrough mode (sanitizes but does not block) |
| `TLS_CERT_PATH` | — | Path to custom PEM certificate. If set, `TLS_KEY_PATH` is also required |
| `TLS_KEY_PATH` | — | Path to custom PEM private key |
| `INBOUND_SCAN` | `true` | `false` = disable background IMAP IDLE scanner (Layer 1) |
| `INBOUND_SCAN_INTERVAL` | `60000` | Polling fallback interval (ms) when IMAP IDLE is unavailable |
| `INBOUND_ALLOWED_SCRIPTS` | — | [Language filter](#language-filter): comma-separated Unicode script names (e.g. `Latin` or `Latin,Cyrillic`). Empty = off |
| `INBOUND_FOREIGN_SCRIPT_SHARE` | `0.3` | Share (0..1) of letters in other scripts at which the language filter quarantines a message |
| `DKIM_VERIFY` | `false` | `true` = penalize emails missing DKIM/SPF authentication headers |
| `HEADER_ANALYSIS_ENABLED` | `true` | AI-powered header forensic analysis for inbound emails. Detects spoofing, relay anomalies, and authentication bypasses. Adds an extra API call per inbound email |
| `STRIP_REMOTE_IMAGES` | `false` | `true` = block all remote images in HTML emails. Tracking pixel removal is always on |
| `PII_REDACTION` | `false` | `true` = redact SSNs, credit cards, and API keys in IMAP email content delivered to clients |
| `MCP_ENABLED` | `false` | Enable MCP server for agent access |
| `MCP_PORT` | `3466` | MCP server port |
| `MCP_PUBLIC_URL` | — | Full public URL for the MCP endpoint shown in the setup UI (e.g. `https://mail.example.com:3466/mcp`). Falls back to `https://<PUBLIC_HOSTNAME>:<MCP_PORT>/mcp`. Also the fallback base for attachment download links when the caller doesn't send `x-carapamail-public-base` |
| `ATTACHMENT_LINK_TTL_MS` | `900000` | Lifetime of `carapamail_download_attachment` links (default 15 min) |
| `CARAPA_MAIL_TOKEN` | — | Bearer token for admin API (empty = no auth). Set this in production |
| `ALLOW_SIGNUP` | `false` | `true` = guests can create accounts via `/setup` without the admin API token |
| `ALLOW_PROMPT_OVERRIDE` | `true` | `false` = prevent accounts from replacing the system filter prompt with a custom one |
| `ALLOW_PROMPT_APPEND` | `true` | `false` = prevent accounts from appending custom text to the system filter prompt |
| `PUBLIC_HOSTNAME` | (auto-detect) | Hostname shown in mail client setup instructions. Falls back to `window.location.hostname` |
| `DB_TYPE` | `sqlite` | `sqlite` or `postgres` |
| `DATABASE_URL` | — | PostgreSQL connection string (required when `DB_TYPE=postgres`). Example: `postgres://user:pass@localhost:5432/carapamail` |
| `AV_COMMAND` | — | CLI antivirus command. Each attachment is piped via stdin; exit code 0 = clean. Example: `clamscan --no-summary -` |
| `AV_TIMEOUT` | `30000` | Antivirus scan timeout (ms). If exceeded, the attachment is treated as suspicious |
| `WEBHOOK_ALLOWED_HOSTS` | — | Comma-separated `host` (any port) or `host:port` entries that account webhooks may point at. Unset/empty = no webhook is ever sent. Saving a webhook URL that is not http(s) or not in the list is rejected with HTTP 400; the list is checked again at send time |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

### Database

By default, CarapaMail uses SQLite (zero-config, stored at `store/carapamail.db`). For larger deployments with many accounts, PostgreSQL is supported:

```bash
# .env
DB_TYPE=postgres
DATABASE_URL=postgres://user:pass@localhost:5432/carapamail
```

Both backends use the same schema and migration system. SQLite databases are stored at `store/carapamail.db` and automatically migrated to the versioned schema on upgrade.

### JEV backend

`AI_FILTER_BACKEND=jev` replaces the LLM with a [JEV](https://docs.typesafe.ai/introduction/quickstart) server: one `POST ${JEV_URL}/v1/systemone` per chunk answers a fixed set of typed threat questions (`noul` probabilities plus an `action` choice) — no tokens to pay for and no JSON to parse. Two servers speak this protocol: a self-hosted [Laya](https://github.com/NandhaKishorM/laya) and the official TypeSafe API.

```bash
# official TypeSafe API (e.g. through a relay that injects the key)
AI_FILTER_BACKEND=jev
JEV_URL=https://api.typesafe.ai
JEV_API_KEY=your-key       # or inject it in your proxy
JEV_MODEL=jev-latest       # required by the official API
JEV_REDACT_PII=true        # email content leaves your network
MAX_PARALLEL_AI_CALLS=8
```

Notes: per-account custom prompts are ignored (a one-time warning is logged); URLs are replaced by `[link N]` placeholders and judged deterministically by the URL scanner instead of by the model; the LLM header-audit pass is skipped (authenticity signals are computed locally). There is no health endpoint, so startup does not probe the server — run `bun run test:jev` to verify credentials and accuracy.

### Language filter

Set `INBOUND_ALLOWED_SCRIPTS` (e.g. `Latin`) to quarantine inbound mail you cannot read. If the share of letters written in other Unicode scripts (Chinese, Japanese, Korean, Cyrillic, Arabic, …) reaches `INBOUND_FOREIGN_SCRIPT_SHARE` (default `0.3`) in the subject (at least 3 such letters) or in subject and text together (at least 10), the message is quarantined with the category `foreign_language`. URLs and email addresses are not counted, and the minimum letter counts keep a stray foreign name or signature from tripping it.

- The check is deterministic and runs before any AI call, so it costs nothing and also works in Lite Mode (`AI_FEATURES_ENABLED=false`).
- It applies to the human inbound context only (inbound scanner and IMAP proxy). Mail read by agents through MCP is not language-filtered.
- Explicit rules and whitelisted senders bypass it.
- An unknown script name disables the filter and logs a warning.

## Filter prompts

Administrators can use **Block sender** on an inbound quarantine entry. The confirmation dialog defaults to the exact sender; selecting **Block domain** expands the rule and deletion to the displayed base domain and all its subdomains. Domain boundaries use the Public Suffix List, including private suffixes, so `random.example.co.uk` targets `example.co.uk`, not `co.uk`. After confirmation, the global inbound Block rule is saved, matching quarantine entries across all connected accounts are removed, and the list refreshes. This local cleanup does not depend on IMAP connectivity. Existing matching mailbox messages across every selectable folder of all connected accounts are deleted by a background job. The quarantine page shows account progress and the completion/partial-failure result. Regular account users cannot invoke or inspect these jobs.

Cleanup uses dedicated IMAP connections with a 30-second limit per account and a two-minute overall limit. A stalled connection is closed without disrupting mailbox readers. Partial failures retain the rule; **Retry cleanup** asks for confirmation and retries using the saved job target even after the original quarantine entry is gone. Local quarantine deletion failures are also reported and can be retried. No deletion is automatically retried. Job status is held in memory for an hour after completion. A service restart interrupts cleanup and loses job status and its retry action, but the saved rule persists.

Future messages matching explicit inbound **Block + From Email** rules (including domain regex rules) are permanently deleted by the inbound scanner on its next scan. This also applies when an IMAP read has already cached a blocking verdict. The scanner must be enabled (`INBOUND_SCAN`, on by default). AI security verdicts and subject/body rules continue through the existing filtering flow. Upstream servers must support UIDPLUS so deletion never expunges unrelated messages; failed automatic deletions are logged and remain blocked via the existing Spam handling. The generated rule takes priority over existing allow rules and remains editable under Rules.

Rules also support regex patterns for manual domain/subdomain blocks, such as `(^|<)[^<>@\s]+@(?:[a-z0-9-]+\.)*example\.com(>|$)`. A manually entered rule does not retroactively delete mailbox contents.

Filter prompts are stored as markdown files in `prompts/`. There are three distinct filtering contexts, each with its own prompt:

| File | Context | Used by |
|------|---------|---------|
| `prompts/outbound-filter.md` | Outbound emails | SMTP proxy — catches credential leaks, data exfiltration, secrets in outgoing mail |
| `prompts/inbound-filter.md` | Inbound emails (humans) | IMAP proxy FETCH filter, inbound scanner — blocks security threats; labels newsletters and marketing with advisory reasons |
| `prompts/inbound-agent-filter.md` | Inbound emails (AI agents) | MCP `carapamail_read_email` tool — also checks prompt injection, social engineering targeting AI, and data exfiltration vectors; newsletters and marketing remain readable |

**Why separate inbound prompts?** AI agents are vulnerable to prompt injection embedded in email content. The agent prompt checks for those threats and attempts to leak data via reply or tool use. Both inbound policies allow newsletters, marketing, and unsolicited bulk mail when no security threat is present. Relevance alone cannot block or automatically move a message; mixed or unknown threat categories retain their security verdict. Explicit manual rules still apply.

MCP reads include a content warning above the message text for content-only classifications, including cached reads. Board's Mail pane displays that same text, so people and agents can both read and share the content without another endpoint or credential. A policy upgrade alone leaves existing blocked decisions and quarantined messages untouched. Releasing an inbound quarantine entry clears blocked inbound and agent scan verdicts for that account, forcing fresh checks on subsequent reads; passed and outbound verdicts are preserved. Entries do not retain IMAP folder/UID identity, so invalidation is scoped to the account rather than a single UID. Repeating the release API request for an already released entry also clears those stale verdicts without relaying the message again. For an entry already removed from the pending-only UI, use Rules → Clear scan cache and retry the read. Account-specific replacement prompts should also be updated if they still instruct the model to block newsletters.

Edit these files to customize the default filtering behavior. Changes take effect on restart (prompts are loaded once on first use). When running in Docker, you can volume-mount `prompts/` to iterate without rebuilding.

Individual accounts can override these defaults via the setup UI — see [Custom filter prompts](#custom-filter-prompts) above.

## MCP tools

When `MCP_ENABLED=true`, carapamail exposes MCP tools on port `MCP_PORT` for AI agents.

### Authentication

MCP clients must authenticate with `Authorization: Bearer <token>`. The token is set per account in the setup UI — accounts sharing the same token are accessible in a single MCP session.

1. Open `/setup`, edit an account, and click **Generate** in the MCP Token section
2. Copy the generated token (it won't be shown again)
3. To give the same MCP client access to multiple accounts, paste the same token into each account
4. Configure your MCP client with the bearer token

### Access control

Each account has MCP permission flags (configurable in the setup UI):

- **MCP read** — allows listing folders, reading and searching emails, downloading attachments, marking messages read or flagged, and moving messages
- **MCP send** — allows composing and sending emails through the account
- **MCP delete** — allows deleting messages. Off by default
- **MCP: save drafts** — allows saving a mail (new or reply) in the account's Drafts folder without sending it. Off by default; independent of **MCP send** (neither grants the other)

A token grants access only to accounts where it is set. Within those accounts, operations are further gated by the per-account flags.

### Available tools

| Tool | Description |
|------|-------------|
| `carapamail_list_accounts` | List accessible accounts (IDs and emails, no passwords) |
| `carapamail_list_folders` | List IMAP folders with message counts |
| `carapamail_list_emails` | List emails in a folder (paginated, newest first; each item includes `attachment_count` and `flagged`; optional `flagged` filter: `true` = only starred, `false` = only unstarred, with totals counting matching mails only) |
| `carapamail_read_email` | Read a specific email by UID (on-demand AI filter on first read); returns attachment metadata (name, type, size) |
| `carapamail_download_attachment` | Get a short-lived download link for one attachment (runs the same security gate as read) |
| `carapamail_search` | Search emails with field/date filters (paginated; items include `flagged`, optional `flagged` filter as in `carapamail_list_emails`) |
| `carapamail_send` | Compose and send an email (goes through outbound filter) |
| `carapamail_save_draft` | Save a draft (new mail or reply, same arguments as `carapamail_send`) in the account's Drafts folder. Nothing is sent and the outbound filter is not involved; the user reviews and sends it from their mail client. Appended with `\Draft` + `\Seen` to the `\Drafts` special-use folder, else `DRAFTS_FOLDER` (created if missing). Returns `{ folder, uid, messageId }` (`uid` is `null` when the server does not report APPENDUID) |
| `carapamail_mark_read` | Mark emails read or unread by UID (`uids` 1..100, `seen: boolean`, optional `folder`, default INBOX). Needs MCP read permission |
| `carapamail_mark_flagged` | Star (`\Flagged`) or unstar emails by UID (`uids` 1..100, `flagged: boolean`, optional `folder`, default INBOX). Needs MCP read permission. Returns `{ updated, flagged }`; `carapamail_read_email` also returns `flagged` |
| `carapamail_delete` | Delete emails by UID (bulk). Needs MCP delete permission |
| `carapamail_move` | Move emails to another folder (bulk) |
| `carapamail_stats` | Get filtering statistics |

All tools accept an optional `account` parameter (account ID or email) to target a specific mailbox. Defaults to the first accessible account.

All list/search tools return paginated results with `{ items, total, page, totalPages, hasMore }`.

**On-demand filtering:** When an agent reads an email via `carapamail_read_email`, carapamail checks if that message has already been AI-scanned. If not, it runs the full filter pipeline (rules → AI inspection) before returning the content. Flagged emails are moved to Spam and blocked from the agent. Results are cached in `message_scans` so subsequent reads are instant. The inbound scanner also populates this cache for new arriving emails.

### Downloading attachments

`carapamail_read_email` only exposes attachment *metadata* (name, type, size) — never the bytes. To fetch the bytes, an agent calls `carapamail_download_attachment` with the email `uid` and the attachment `filename` (plus optional `index` to disambiguate duplicate filenames). It runs the **same inbound security gate** as a read — emails the AI filter blocked/quarantined, and attachments the scanner flags as dangerous, are refused — then returns:

```json
{ "url": "…/attachments/<token>", "filename": "invoice.pdf", "content_type": "application/pdf", "size": 159151, "expires_at": "…" }
```

The `url` is a short-lived, single-purpose link served at `GET /attachments/<token>` on the **MCP port** (so it rides the same ingress the agent already uses to reach `/mcp`). The token is the only credential (stored sha256-hashed; TTL `ATTACHMENT_LINK_TTL_MS`, default 15 min). Fetch the URL to stream the bytes before it expires.

**Link host.** carapa-mail can't infer which network path the caller used (a proxy may rewrite `Host`), so the calling ingress *declares* the base via the `x-carapamail-public-base` header; carapa-mail falls back to `MCP_PUBLIC_URL`, then `PUBLIC_HOSTNAME`, then the request host. For example, agents reaching carapa-mail through the carapa-box api-relay get a relay-reachable `http://api-relay:8080/carapa-mail/attachments/<token>` link, and carapa-board fetches the bytes server-side and re-hosts them so its web users can open them.

## Webhooks

Each account can have a webhook (`webhookUrl`, write-only `webhookToken`; the API only returns `webhookTokenSet`; an empty string clears a field). When the inbound scanner lets a new message pass and the message has reached its final folder (after the `move_to` move, or after the INBOX UID-refresh bounce), carapa-mail sends one `POST <webhookUrl>` with `Content-Type: application/json` and, if a token is set, `Authorization: Bearer <token>`. Rejected/quarantined mail, the first-run baseline and already-scanned messages never fire. The body is a CarapaBrain `POST /events` envelope with metadata only (no body text, attachments or other headers):

```json
{"type":"webhook_received","timestamp":"2026-01-01T12:00:00.000Z","payload":{"source":"carapa-mail","event":"mail.received","account":"me@example.com","account_id":"me","message_id":"<abc@example.com>","folder":"INBOX","uid":123,"uid_validity":456,"from":"Alice <alice@example.com>","subject":"Hello","date":"2026-01-01T11:59:00.000Z","categories":[]}}
```

`folder`/`uid` are the message's final location; `uid` is `null` only for a `move_to` move whose server reply has no UID map. The subject is cut to 300 characters.

For a message that stays in INBOX the event is sent only when both bounce moves (INBOX → Incoming → INBOX) return a UID map, so `uid` is the real new INBOX UID; if the MOVE of either step fails, nothing is sent. Servers that do not return UID maps for MOVE (no UIDPLUS) get no webhooks (one warning per account in the log; scanning itself is unchanged). A restart or a failed move can lose a notification; receivers should dedupe by `message_id`.

Delivery never blocks or changes scanning. A response with status 2xx counts as delivered; 3xx (redirects are not followed), 4xx, 5xx, a 10 s timeout or a network error is a failure. A failed delivery is retried after about 2 s and 10 s: **at most 3 attempts**, in memory only. After the last failure carapa-mail writes one warning log and one audit-log entry (direction `webhook`). A restart during retries loses that notification, and a receiver that accepted but timed out may get a duplicate, so receivers should dedupe by `message_id`.

**Pointing it at CarapaBrain:** set the URL to `http://<brain-host>:3100/events` and the token to a CarapaBrain webhook token for the receiving project, and add `<brain-host>` (or `<brain-host>:3100`) to `WEBHOOK_ALLOWED_HOSTS`. The default `docker-compose.yml` shares no network with carapa-brain, so either use `host.docker.internal:3100` (`host-gateway` is already in `extra_hosts`) or attach both containers to a shared network. If an HTTP proxy env is set, add the brain host to `NO_PROXY`.

## Admin API

All endpoints return JSON. If `CARAPA_MAIL_TOKEN` is set, include `Authorization: Bearer <token>`.

```
GET  /setup                       — account management UI

GET  /api/accounts                — list accounts (no passwords)
POST /api/accounts                — add account
PUT  /api/accounts/:id            — update account
DELETE /api/accounts/:id          — remove account
POST /api/accounts/:id/test       — test IMAP + SMTP connectivity

GET  /health                      — health check
GET  /stats                       — filtering statistics (?account=)
GET  /quarantine                  — list quarantined messages (?status=pending&account=)
GET  /quarantine/:id              — get quarantine entry details
POST /quarantine/:id/release      — release and relay to upstream
DELETE /quarantine/:id            — permanently delete

GET  /audit                       — audit log (?limit=100&offset=0&account=)

GET  /rules                       — list filter rules
POST /rules                       — create rule (body: {type, match_field, match_pattern, priority, direction})
DELETE /rules/:id                 — delete rule
```

### Filter rules

Rules are evaluated before the AI agent, in priority order. Rule types:

| `type` | `match_field` | Effect |
|--------|---------------|--------|
| `allow` | `from`, `to`, `subject`, `body` | Skip AI, pass through |
| `block` | same | Reject immediately |
| `quarantine` | same | Quarantine without AI call |

`match_pattern` is a regex (case-insensitive). `direction` controls when the rule applies: `inbound`, `outbound`, or `both` (default).

**Decision priority (inbound):** explicit rules → auto-whitelist → log-only mode → language filter (if enabled) → AI filter.
**Decision priority (outbound):** DLP (secrets scan) → explicit rules → log-only mode → AI filter.

Rules always take precedence over auto-whitelisting — a `block` rule will override a whitelisted sender.

### Auto-whitelist

When you send an outbound email, the recipients' addresses and domains are automatically added to a whitelist. Replies from those contacts pass through without AI filtering, unless an explicit rule overrides it. The whitelist can be managed from the admin UI or via the API.

Adding a manual whitelist entry releases all matching pending inbound and outbound quarantine entries before returning; any message deliveries then run in the background. The admin UI saves one global entry under `account_id = 'default'`, which applies to all current and future accounts, and releases matches across connected accounts. Regular users can affect only their own account. API callers can specify `account_id` to target one authorized account; only admins can write or delete the global scope. Email matching is exact and case-insensitive, and matches the sender's address even when the From header includes a display name; domain entries match the domain and all its subdomains (for example, `xtb.com` also matches `support@mail.xtb.com`, but not `support@notxtb.com`). Adding the same entry again also processes any new pending matches.

The Whitelist table groups identical patterns and shows their account scope, including account email addresses, source, and date. Global entries are labeled **All accounts (global)** and are read-only for regular users. Migration v12 makes older `default` entries global and consolidates manual copies covering every connected account into one global entry (requiring at least two accounts); partial account scopes and outbound contact entries are preserved. Saving a global manual entry also removes redundant manual copies for that pattern.

The Whitelist tab reports release progress and delivery failures. Inbound scanner records without stored message bytes are released without resending; stored inbound messages are relayed only to the owning account. Manually whitelisting also releases matching outbound messages, relaying them through their owning account to the To/Cc/Bcc recipients recorded in the stored message; Bcc headers are removed before delivery. The original SMTP envelope is not stored, so envelope-only recipients cannot be recovered. Missing message bytes or recipients are reported as delivery failures. Future outbound mail still goes through outbound security checks; automatic contact whitelisting does not release queued outgoing messages. A release is claimed once before delivery, so simultaneous requests cannot send it twice. Failed or ambiguous deliveries are reported and never automatically retried. Blocked inbound and agent scan caches are cleared for the affected accounts, and both read paths honor the account whitelist after explicit rules. Existing explicit Block rules still take precedence. Background job status is in memory and is lost on restart; the whitelist entries remain saved.

### Examples

Always allow from your domain (inbound only):
```bash
curl -X POST http://localhost:3200/rules \
  -H "Content-Type: application/json" \
  -d '{"type":"allow","match_field":"from","match_pattern":"@yourdomain\\.com$","priority":10,"direction":"inbound"}'
```

Block sending to a specific address:
```bash
curl -X POST http://localhost:3200/rules \
  -H "Content-Type: application/json" \
  -d '{"type":"block","match_field":"to","match_pattern":"^spamtrap@example\\.com$","direction":"outbound"}'
```

## Docker

### Quick install (Docker Hub, no git)

CarapaMail installs from Docker Hub with one command; the git repository is for developers. You need Docker with the compose plugin and nothing else.

```bash
curl -fsSL https://carapa.ai/install | bash -s -- mail
```

Until that script is online, use the release bundle, a small `carapa-mail-deploy` image that carries the compose files, the prompts and the installer (the version is `version` in `package.json`; the bundle is extracted read-only and never written to):

```bash
V=0.9.0-beta.6
R=${INSTALL_DIR:-$HOME/carapa}/releases/carapa-mail-$V
mkdir -p "$(dirname "$R")"
cid=$(docker create carapaai/carapa-mail-deploy:$V /none) && docker cp "$cid:/bundle" "$R" && docker rm "$cid"
chmod -R a-w "$R"
"$R/bin/quick-install.sh"
```

The installer pulls the images named in `MANIFEST.json`, starts CarapaMail and waits for `/health`. At the end it prints the setup URL (`http://localhost:3200/setup`) and the admin token file.

| Option | Effect |
|--------|--------|
| `--deploy-dir <dir>` | `.env`, the generated `docker-compose.override.yml` and the install state (default `~/carapa/deploy/carapa-mail`) |
| `--secrets-dir <dir>` | Docker secret files (default `~/.carapa/secrets/mail`) |
| `--postgres` | PostgreSQL 18 instead of SQLite |
| `--webmail` | Add SnappyMail webmail on `http://localhost:8888`; sets `ALLOW_INSECURE_AUTH=[REDACTED]` (see [Configuration](#configuration)) |
| `--mcp` | Enable the MCP server (`MCP_ENABLED=true`, `MCP_PORT=3477`, `MCP_PUBLIC_URL=http://carapa-mail-carapamail-1:3477/mcp`) |
| `--lan` | Publish SMTP, IMAP and HTTP on all interfaces (see below) |
| `--image-namespace <ns>` | Docker Hub namespace of the images (default `carapaai`) |
| `--images prebuilt\|build` | `prebuilt` (default in a bundle) pulls the published images; `build` (default in a git checkout) builds from source |
| `--non-interactive` | Never prompt |

What it sets up:

- **Ports on 127.0.0.1.** SMTP, IMAP and the admin HTTP port are published on `127.0.0.1` only (`PUBLISH_ADDR=127.0.0.1` in `.env`), so they are not reachable from the LAN. `--lan` sets `PUBLISH_ADDR=0.0.0.0` and prints a warning: anyone who can reach the host can then reach them, and with `--webmail` plaintext logins are accepted. Inside the container `BIND_HOST` stays `0.0.0.0` (published ports need it). A re-run without `--lan` keeps what `.env` says; edit `PUBLISH_ADDR` to close the ports again.
- **Secrets** in `~/.carapa/secrets/mail`: `carapa_mail_token`, `carapa_mail_encryption_key`, `carapa_mail_postgres` (with `--postgres`) and an empty `anthropic_api_key`. The container runs as UID 1000 and sees each file with its host owner and mode, and only root can hand files to another UID. So with host UID 1000 or root the files are mode 600 (owned by UID 1000); for any other user they are mode 644 inside a mode 700 directory, so other host users cannot reach them but the container can. No `sudo chown` is needed.
- **Rule-only mode.** Without an LLM key it starts with `AI_FEATURES_ENABLED=false` (rules and security scanners only). To enable AI filtering, put the key in `<secrets dir>/anthropic_api_key`, set `AI_FEATURES_ENABLED=true` in `.env` and re-run the installer.
- **Networks.** `docker-compose.yml` attaches CarapaMail to the external networks `egress_proxy` and `agent_egress`. CarapaMail itself does not need them (nothing in `src/` uses them); they are the CarapaBox networks, on which the box api-relay and sandbox agents reach CarapaMail. The installer joins the ones that exist (CarapaBox created them) and otherwise leaves them out. It never creates them: CarapaBox's egress proxy creates them as internal networks and refuses to start when a network of that name already exists. Install CarapaBox later and re-run the installer to join them. The generated override removes them with Compose's `!override` tag, so the installer needs Docker Compose 2.24.4 or newer.
- **Re-run is safe.** Run the installer again, from a newer bundle, to update the images and compose files; `.env`, the secrets and the `store` volume are kept, and an unchanged install is not recreated. The database engine of an existing install and its PostgreSQL major version never change automatically: the installer refuses and explains (a PostgreSQL 17 volume needs `migrate-to-pg18.sh`, see [MIGRATION.md](MIGRATION.md)).

Run the Compose commands the installer prints at the end (they carry the `-f` and `-p` flags) for logs, stop and restart. The project name is `carapa-mail`.

### Manual / from source

The rest of this section is the manual path: clone the repository, build or pull the images yourself, create the secrets and run `docker compose`. Docker Compose files bind SMTP, IMAP and HTTP to `127.0.0.1` unless `PUBLISH_ADDR` in `.env` says otherwise (`PUBLISH_ADDR=0.0.0.0` publishes them on every interface). Earlier versions of `docker-compose.yml` published them on all interfaces.

### Build

```bash
# Build the hardened image (Alpine-based, multi-stage, non-root)
./build.sh

# Force rebuild without cache
./build.sh --no-cache
```

The script builds `carapamail:latest`, `snappymail:latest` and the patched `carapamail-postgres:17` / `:18` images (from `postgres/`), then runs a CVE scan on all of them (via Docker Scout or Trivy) if available.

### Using the published images

Instead of building, you can pull the released images from Docker Hub (amd64 only) and give them the local names the compose files use. Compose then starts them without building. Use the version of your checkout (`version` in `package.json`):

```bash
V=0.9.0-beta.6
docker pull carapaai/carapa-mail:$V          && docker tag carapaai/carapa-mail:$V carapamail:latest
docker pull carapaai/carapa-mail-webmail:$V  && docker tag carapaai/carapa-mail-webmail:$V snappymail:latest      # webmail only
docker pull carapaai/carapa-mail-postgres:$V-pg18 && docker tag carapaai/carapa-mail-postgres:$V-pg18 carapamail-postgres:18   # PostgreSQL only
```

Only PostgreSQL 18 is published, for new installs with `docker-compose.postgres18.yml`. An existing PostgreSQL 17 install (`docker-compose.postgres.yml`) keeps building `carapamail-postgres:17` with `./build.sh`; PostgreSQL 18 cannot open its data without a migration.

Licenses: SnappyMail is AGPL v3 and PostgreSQL uses the PostgreSQL License. Their license texts are in each image under `/usr/share/licenses/`; SnappyMail's source is the upstream [release](https://github.com/the-djmaze/snappymail/releases), and its image is built from [`webmail/`](webmail/).

`docker compose up --build` (or `./build.sh`) rebuilds from source and replaces those local names again. Maintainers publish a release with `scripts/publish-images.sh --namespace <ns>` (dry run) and `--push` after `./build.sh`; it never logs in and refuses an image whose version label differs from `package.json`. It also builds and pushes `<ns>/carapa-mail-deploy:<version>` (never `:latest`) for the quick install, from the release tag `v<version>` with an explicit file allow-list (`BUNDLE_FILES` in the script); `--ref <git-ref>` builds it from another ref and `--bundle-only` builds just that image locally. Tag the release before publishing.

### Start / Stop

Use `start.sh` to manage all configurations:

```bash
./start.sh                       # SQLite (default)
./start.sh --postgres            # PostgreSQL
./start.sh --webmail             # SQLite + SnappyMail webmail
./start.sh --postgres --webmail  # PostgreSQL + webmail
./start.sh --down                # Stop all services
```

When using `--webmail`, SnappyMail connects to CarapaMail over the internal Docker network without TLS, so you must set `ALLOW_INSECURE_AUTH=true` in your `.env` file. See [ALLOW_INSECURE_AUTH](#configuration) for details.

`start.sh` cannot start the PostgreSQL 18 variant (it only knows `docker-compose.yml` and `docker-compose.postgres.yml`, and `--down` does not stop a PG18 stack); use the `docker compose -f docker-compose.postgres18.yml` commands below.

Four Docker Compose files are in the repository root:

| File | Purpose |
|------|---------|
| `docker-compose.yml` | CarapaMail with SQLite (default, single container) |
| `docker-compose.postgres.yml` | CarapaMail + PostgreSQL 17 (volume `pgdata`, image built from `postgres/`) |
| `docker-compose.postgres18.yml` | CarapaMail + PostgreSQL 18 (volume `pgdata18`, image built from `postgres/`), for fresh installs |
| `docker-compose.webmail.yml` | Optional SnappyMail overlay, combined with one of the files above (`-f docker-compose.yml -f docker-compose.webmail.yml`) |

Pick one database file; add the webmail file on top if you want it.

### Secrets (all database variants)

The compose files read credentials from Docker secrets, not from `.env`. Each secret is a file at `${SECRETS_DIR}/<name>` on the host, mounted at `/run/secrets/<name>`:

| Secret file | Used for | Env fallback |
|-------------|----------|--------------|
| `anthropic_api_key` | LLM API key | `ANTHROPIC_AUTH_TOKEN` |
| `carapa_mail_token` | Admin API token | `CARAPA_MAIL_TOKEN` |
| `carapa_mail_encryption_key` | Encryption key for stored account passwords, used only on a fresh install (see below) | `CARAPA_MAIL_ENCRYPTION_KEY` |
| `carapa_mail_postgres` | Postgres password (PostgreSQL files only) | `CARAPA_MAIL_POSTGRES` |

- **`docker compose up` does not work without them.** Every compose file declares these secrets as `file: ${SECRETS_DIR}/<name>`, so `SECRETS_DIR` must be set (shell or `.env` next to the compose file) to a host directory that contains one file per secret the chosen compose file declares. A missing file or unset `SECRETS_DIR` makes Compose refuse to start. `.env` must also exist, because the compose files load it with `env_file`.
- Inside the container, `SECRETS_DIR` is fixed to `/run/secrets`. `src/config.ts` (`readSecret`) reads `/run/secrets/<name>` first and falls back to the environment variable above (for example from `.env`) only when the file is missing or empty.
- The Postgres password is **only** read from the `carapa_mail_postgres` secret by the `postgres` container (`POSTGRES_PASSWORD_FILE`); setting `CARAPA_MAIL_POSTGRES` in `.env` is not enough.

```bash
mkdir -p secrets && chmod 700 secrets
printf '%s' 'sk-ant-...'          > secrets/anthropic_api_key
openssl rand -hex 32 | tr -d '\n' > secrets/carapa_mail_token
openssl rand -hex 32 | tr -d '\n' > secrets/carapa_mail_encryption_key
openssl rand -hex 24 | tr -d '\n' > secrets/carapa_mail_postgres   # PostgreSQL variants only
chmod 600 secrets/*

# .env.example sets BIND_HOST=0.0.0.0; without it the servers listen only inside the
# container (default 127.0.0.1) and the published ports do not answer. The host side is
# limited by PUBLISH_ADDR (127.0.0.1 in .env.example).
cp .env.example .env
echo "SECRETS_DIR=$PWD/secrets" >> .env

# Last step: the container runs as UID 1000 and sees each secret with its host owner and mode.
# Hand the files to UID 1000 (skip this if your host user is already UID 1000).
# After this you need sudo to read or edit them.
sudo chown 1000:1000 secrets secrets/*
```

If CarapaMail cannot read a secret file, `readSecret` does not report an error; it silently falls back to the environment variable, which is usually unset. Check file ownership first if the API key or admin token appears to be missing. (The `postgres` container reads its password file as root, so it is not affected.)

Keep `secrets/` out of version control.

**Encryption key order.** The key that encrypts stored account passwords is chosen in this order:

1. `CARAPA_MAIL_ENCRYPTION_KEY` (64 hex characters) from the environment or `.env`, if set.
2. Otherwise the `carapa_mail_encryption_key` secret, if the file is non-empty:
   - if `/app/store/.encryption-key` already exists, **that file's key is kept** and the secret is ignored (CarapaMail logs one warning when the two differ or the secret is not 64 hex characters);
   - if no `.encryption-key` file exists, the secret is used and no key file is written;
   - if the secret is not 64 hex characters and there is no `.encryption-key` file, CarapaMail refuses to start rather than generate a different key.
3. Otherwise `/app/store/.encryption-key`, if it exists.
4. Otherwise CarapaMail generates a key and writes it to `/app/store/.encryption-key`.

Existing installs keep `store/.encryption-key`. Older versions ignored the secret, so any install that has already started has a `.encryption-key` file holding the key that encrypted its data, and a secret file that differs from it (for example the random one from the snippet above) has no effect. Switching an existing install to a different key is not supported automatically: stored passwords would become undecryptable, and there is no re-encryption or key-rotation command.

Back up the key you actually use: the secret file, your `CARAPA_MAIL_ENCRYPTION_KEY` value, or the `.encryption-key` file in the `store` volume. Without it, stored account credentials cannot be decrypted.

### SQLite (default)

Zero-config, single-container setup. Good for personal use and small deployments.

`docker-compose.yml` attaches CarapaMail to two external networks, `egress_proxy` and `agent_egress`. CarapaBox creates them; Compose fails if they do not exist. Do not create them yourself: CarapaBox's egress proxy creates them as internal networks and refuses to start when a network of that name already exists. Without CarapaBox, leave them out with a `docker-compose.override.yml` next to `docker-compose.yml` (Docker Compose 2.24.4 or newer):

```yaml
services:
  carapamail:
    networks: !override
      - default
```

If you created them with `docker network create` earlier, stop CarapaMail and remove them (`docker network rm egress_proxy agent_egress`) before installing CarapaBox.

Then create the secrets and `.env` as shown above (skip `carapa_mail_postgres`) and start:

```bash
docker compose up -d
```

### PostgreSQL

For larger deployments with many accounts or when you want a proper database. Uses PostgreSQL 17.

```bash
# Create secrets/ and .env as shown above, including secrets/carapa_mail_postgres

docker compose -f docker-compose.postgres.yml up -d
```

CarapaMail waits for PostgreSQL to pass its healthcheck before starting. The database, user, and schema are created automatically.

### PostgreSQL 18

Use `docker-compose.postgres18.yml` for **fresh installs** that have no existing PostgreSQL data. It runs `carapamail-postgres:18` (built from `postgres:18.4-alpine`, see [Security hardening](#security-hardening)) on a separate volume, `pgdata18`. PostgreSQL 18 moved `PGDATA` to `/var/lib/postgresql/<major>/docker`, so this file mounts the parent `/var/lib/postgresql`.

```bash
# Create secrets/ and .env as shown above, including secrets/carapa_mail_postgres

docker compose -f docker-compose.postgres18.yml up -d
```

> **Warning: existing PostgreSQL 17 users must migrate first.** A PG17 data directory does not work in place. PG18 does not fail on it; it starts a new, empty cluster, so your data looks gone. Do not just switch compose files. Run `./migrate-to-pg18.sh` (dump and restore; your PG17 volume is kept for rollback), then use the PG18 file. See [MIGRATION.md](MIGRATION.md). If you stay on PG17, keep using `docker-compose.postgres.yml`.

### Security hardening

All compose files apply the same hardening:

- **Hardened image** — Alpine-based, multi-stage build, pinned Bun version, SUID/SGID bits stripped, non-root user (UID 1000)
- **Read-only filesystem** — only the `store` volume and `/tmp` (tmpfs) are writable
- **All capabilities dropped** — `cap_drop: ALL` (PostgreSQL gets the minimum it needs: `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`, `CHOWN`)
- **No privilege escalation** — `no-new-privileges:true`
- **Init process** — `init: true` for proper signal handling and zombie reaping
- **Healthcheck** — automatic container health monitoring via `/health` endpoint
- **Resource limits** — memory and PID caps prevent runaway processes
- **PostgreSQL not exposed** — only reachable by carapamail over the internal Docker network
- **Patched PostgreSQL image** — `postgres/Dockerfile` rebuilds the official Alpine image with upgraded packages and `su-exec` in place of the outdated `gosu` binary (CVE-2025-68121). Compose builds it on first start; rebuild with `docker compose -f <file> build postgres` to pick up new patch releases

### Ports

| Port | Service | Compose variable |
|------|---------|-----------------|
| 2525 | SMTP proxy | `SMTP_PORT` |
| 1993 | IMAP proxy | `IMAP_PROXY_PORT` |
| 3200 | Admin UI + API | `HTTP_PORT` |
| 3466 | MCP server | `MCP_PORT` |

### Customizing filter prompts

The `prompts/` directory is volume-mounted read-only. Edit the files on the host and restart:

```bash
docker compose restart carapamail
```

### Connecting to host services

If `ANTHROPIC_BASE_URL` points to a service running on the host machine (e.g. Ollama, llama.cpp, LiteLLM):

```bash
ANTHROPIC_BASE_URL=http://host.docker.internal:11434
```

The `host.docker.internal` hostname is automatically resolved to the host gateway.

### Sandbox stack

CarapaMail can also run as a sandbox stack via `carapa-box`:

```bash
# From carapa-box
./sandbox start carapamail
```

## Project structure

```
src/
  index.ts              — bootstrap
  config.ts             — env-derived config
  crypto.ts             — AES-256-GCM encryption + TLS certificate generation
  accounts.ts           — account registry (CRUD, auth, in-memory cache)
  db/
    index.ts            — async database API (accounts, quarantine, audit, rules, scanner state, scans)
    adapter.ts          — DbAdapter interface
    sqlite-adapter.ts   — SQLite adapter (bun:sqlite)
    pg-adapter.ts       — PostgreSQL adapter (pg)
    schema.ts           — dialect-aware DDL
    migrations.ts       — version-based migration runner
  types.ts              — shared types
  inbound-scanner.ts    — per-account IMAP IDLE + poll scanner
  webhook.ts            — per-account webhook delivery (mail.received events, retries)
  imap-options.ts       — per-host ImapFlow options (COMPRESS=DEFLATE off for Yahoo)
  smtp/
    server.ts           — SMTP server (auth-based account routing)
    handler.ts          — parse → inspect → relay/quarantine
    relay.ts            — per-account transporter pool
  imap/
    proxy.ts            — IMAP proxy (deferred auth, per-account upstream routing)
    interceptor.ts      — FETCH response interception
    sanitizer.ts        — HTML sanitization, PII redaction, prompt injection stripping
  agent/
    filter.ts           — filter entry point (LLM backend, chunking, backend dispatch)
    jev-filter.ts       — JEV backend (typed questions → verdict)
    jev-links.ts        — URL → [link N] placeholders + cached domain verdicts (JEV)
    eval-concurrency.ts — opt-in concurrent runner for the eval suites (EVAL_CONCURRENCY)
    prompts.ts          — prompt loader + regex patterns
  email/
    parser.ts           — mailparser wrapper (encryption/signature detection)
    quarantine.ts       — quarantine storage
    dlp-rules.ts        — DLP pattern definitions (28 rules for API keys, tokens, PII, crypto)
    dlp-scanner.ts      — DLP scoring engine
    secret-scanner.ts   — entropy-based secret/API key detection
    redactor.ts         — PII + secret masking before AI calls
    script-filter.ts    — language filter (INBOUND_ALLOWED_SCRIPTS)
  http/
    server.ts           — admin HTTP server
    routes.ts           — REST endpoints + account CRUD API
    setup-ui.ts         — embedded setup page (inline HTML + JS)
  mcp/
    server.ts           — MCP server (agent tool access)
    tools.ts            — MCP tool definitions (multi-account)
    imap-client.ts      — per-account IMAP client pool
scripts/
  test-llm.sh, test-jev.sh — eval runners (force a backend, preflight, concurrency)
  check-filter-backend.ts  — eval preflight
prompts/
  inbound-filter.md       — inbound filter prompt (humans via webmail/IMAP)
  inbound-agent-filter.md — inbound filter prompt (AI agents via MCP, stricter)
  outbound-filter.md      — outbound filter prompt (SMTP)
```

## Troubleshooting

### Upgrading from an older version

- **LLM key secret name fixed.** The compose files mounted the LLM key as `/run/secrets/anthropic_auth_token`, but CarapaMail reads `/run/secrets/anthropic_api_key`, so the secret was ignored and only an `ANTHROPIC_AUTH_TOKEN` env value worked. The secret is now declared as `anthropic_api_key`. If you maintain your own compose file, rename the secret there too.
- **Legacy upgrade paths removed.** Pre-`schema_version` SQLite databases are no longer detected, and CarapaMail passwords still stored in the old encrypted format no longer log in. Both were converted automatically by earlier versions (password on first login). If you skip versions, start 0.9.0-beta.4 once and log in with each account first, or set a new CarapaMail password in `/setup`.
- **New `mcp_draft_enabled` and webhook columns** are added by migrations 13 and 14 on startup; nothing to do.

### Yahoo connections dropping every few minutes

Yahoo's IMAP servers corrupt the COMPRESS=DEFLATE stream (zlib "invalid distance too far back"), which used to drop the connection about every five minutes. CarapaMail now disables IMAP compression for `*.yahoo.*` hosts automatically (inbound scanner and MCP client); all other hosts keep it.

### LAN access (connecting from another device on the network)

By default, all servers bind to `127.0.0.1` (localhost only). To allow connections from other devices on your LAN:

1. Set `BIND_HOST=0.0.0.0` in your `.env`. With Docker, also set `PUBLISH_ADDR=0.0.0.0` (the compose files publish on `127.0.0.1` by default; the quick installer does it with `--lan`)
2. If your mail client requires plaintext authentication (no TLS), also set `ALLOW_INSECURE_AUTH=true`

> **Note:** `ALLOW_INSECURE_AUTH=true` disables STARTTLS/TLS on SMTP due to a limitation in the underlying `smtp-server` library. This means you must choose one mode:
> - **Secure (default):** `ALLOW_INSECURE_AUTH=false` — TLS and STARTTLS work normally, plaintext AUTH is rejected.
> - **Insecure (LAN):** `ALLOW_INSECURE_AUTH=true` — plaintext AUTH is allowed, but SMTP TLS/STARTTLS will not work.
>
> IMAP is unaffected — it supports both secure and insecure connections regardless of this setting.

### Using standard ports (993, 587)

If your mail client ignores custom ports (e.g. Outlook), you can use the standard IMAP/SMTP ports:

```bash
IMAP_PROXY_PORT=993
SMTP_PORT=587
```

On Linux, ports below 1024 require elevated permissions. Grant Bun the capability once:

```bash
sudo setcap 'cap_net_bind_service=+ep' $(which bun)
```

After this, `bun run start` works without `sudo`.

## Support & Bugs

- **Reporting Bugs**: Please use [GitHub Issues](https://github.com/carapa-ai/carapa-mail/issues) exclusively to report bugs or request features.
- **Support**: During the Beta phase, formal support is not provided for non-commercial users. We do our best to monitor issues, but cannot guarantee response times.
- **Commercial Support**: Priority support is available to commercial license holders. See [COMMERCIAL.md](COMMERCIAL.md) for details.

## Contributing

We welcome contributions to CarapaMail! Whether it's fixing bugs, improving documentation, or suggesting new features, your help is appreciated.

By submitting a Pull Request, you agree to the following:
1. Your contribution is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).
2. You grant **Regun Software SRL** a non-exclusive, perpetual, irrevocable, royalty-free, worldwide license to use, modify, and distribute your contribution as part of both the non-commercial and commercial versions of CarapaMail.

## License

Copyright (c) 2026 Regun Software SRL

This project is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE).

**Personal / self-hosted use** — free and unrestricted. Run it on your own server for yourself, your family, or your homelab.

**Enterprise / commercial use** — requires a separate commercial license. Contact **hello@carapa.ai** for terms.
