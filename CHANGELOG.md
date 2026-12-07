# Changelog

All notable changes to CarapaMail are listed here. Versions follow [Semantic Versioning](https://semver.org/) pre-release numbering during the beta.

## [Unreleased]

## [0.9.0-beta.7] - 2026-12-07

### Added

- **Quick installer** — `bin/quick-install.sh` installs CarapaMail from Docker Hub without git: it creates the secrets, `.env` and a generated compose override, pulls the published images, starts the stack and waits for `/health`. It ships in the new `carapaai/carapa-mail-deploy:<version>` bundle image (compose files, prompts, installer, `MANIFEST.json`), built and pushed by `scripts/publish-images.sh`. Options: `--postgres`, `--webmail`, `--mcp`, `--lan`, `--deploy-dir`, `--secrets-dir`, `--image-namespace`. Re-running updates images and keeps `.env`, secrets and data. See "Quick install" in the README.
- **`PUBLISH_ADDR`** — host address the compose files publish SMTP, IMAP and HTTP on (default `127.0.0.1`).

### Changed

- **Docker ports bind to localhost.** `docker-compose.yml` used to publish SMTP, IMAP and HTTP on all interfaces; it now uses `PUBLISH_ADDR` like the PostgreSQL files (default `127.0.0.1`). Set `PUBLISH_ADDR=0.0.0.0` in `.env` to keep LAN access.
- **Do not create the CarapaBox networks by hand.** The README used to say `docker network create egress_proxy` / `agent_egress` for a standalone install. CarapaBox's egress proxy refuses to start when those networks exist without having been created by it, so a standalone install now leaves them out with a `docker-compose.override.yml` (see "SQLite" in the README). If you created them earlier, remove them before installing CarapaBox.

### Fixed

- **`/health` answers without authentication.** It returned 401 whenever an admin token was set and `ALLOW_SIGNUP` was off, so the Docker healthcheck never passed, the container stayed `unhealthy` and the webmail container (which waits for a healthy CarapaMail) never started.

## [0.9.0-beta.6] - 2026-12-07

### Added

- **Published Docker images** — `carapaai/carapa-mail`, `carapaai/carapa-mail-webmail` and the patched PostgreSQL 18 image `carapaai/carapa-mail-postgres` (`<version>-pg18`) on Docker Hub, so a new install can pull instead of build. The webmail and PostgreSQL images carry their upstream license texts under `/usr/share/licenses/`. `scripts/publish-images.sh` tags and pushes the locally built images; see "Using the published images" in the README.

### Fixed

- **JEV filter** — a model `quarantine` choice with no threat category at or above `JEV_CATEGORY_THRESHOLD` is now downgraded to `pass` instead of quarantining the mail; `unsolicited_bulk` does not count as a threat. `JEV_REQUIRE_SIGNAL_FOR_QUARANTINE=false` restores trusting the choice alone.
- **Whitelist** — the background inbound scanner honours email whitelist entries for senders written with a display name (`Name <addr>`).

### Security

- `cross-spawn` 7.1.2 (CVE-2026-137197, CVE-2026-137198, CVE-2026-137199; Windows-only command injection) through a dependency override.

## [0.9.0-beta.5] - 2026-11-29

Changes since the public 0.9.0-beta.4 release.

### Added

- **Language filter** — `INBOUND_ALLOWED_SCRIPTS` (e.g. `Latin`) quarantines human inbound mail written mostly in other Unicode scripts (Chinese, Japanese, Korean, Cyrillic, …) as `foreign_language`, before any AI call. Threshold via `INBOUND_FOREIGN_SCRIPT_SHARE` (default `0.3`). Rules and whitelisted senders bypass it.
- **Per-account webhooks** — each account can POST a metadata-only `mail.received` event (CarapaBrain `/events` envelope) for every new inbound mail that passed the filter. Optional bearer token stored encrypted; destinations restricted by `WEBHOOK_ALLOWED_HOSTS`; up to 3 delivery attempts, final failures written to the audit log. Configurable in the setup UI.
- **MCP `carapamail_save_draft`** — saves a new mail or reply in the account's Drafts folder without sending it. Gated by a new per-account **MCP: save drafts** permission (off by default, independent of MCP send). `DRAFTS_FOLDER` sets the fallback folder.
- **MCP `carapamail_mark_flagged`** — star or unstar mails by UID. List, search and read results now include `flagged`, and `carapamail_list_emails` / `carapamail_search` accept a `flagged` filter.
- **Docker secret for the encryption key** — the `carapa_mail_encryption_key` secret is honoured on fresh installs; existing installs keep `store/.encryption-key` (a warning is logged if the two differ).

### Security

- PostgreSQL images are now built locally (`postgres/Dockerfile`, tagged `carapamail-postgres:17` / `:18`) from the official Alpine images, with Alpine packages upgraded and `gosu` replaced by `su-exec`. The upstream `gosu` binary is built with an old Go toolchain (CVE-2025-68121 and others). Both PostgreSQL compose files use this image; `docker compose up` builds it on first start. `build.sh` now builds and scans these images instead of the stock `postgres:17-alpine`.
- SnappyMail webmail image moved to `php:8.3-fpm-alpine3.23` and upgrades Alpine packages at build time.
- Dependency overrides raised for vulnerable transitive packages (`@hono/node-server` 2.x, `qs` 6.16.1+, `body-parser`, `fast-uri`, `form-data`, `ip-address`, `proxy-addr`).

### Fixed

- Compose files mounted the LLM key secret as `anthropic_auth_token` while CarapaMail reads `anthropic_api_key`, so the secret was ignored. The secret is now declared as `anthropic_api_key`.
- Yahoo IMAP connections dropped about every five minutes because of a corrupted COMPRESS=DEFLATE stream; compression is now disabled for Yahoo hosts only.

### Changed

- Dependencies updated (`@modelcontextprotocol/sdk` 1.32, `imapflow` 1.7, `mailparser` 3.14, `nodemailer` 10, `pg` 8.23, `smtp-server` 3.21) with security overrides for transitive packages.
- README: Docker secrets setup (UID 1000 ownership, encryption key order), PostgreSQL 18 compose file, webhooks, language filter, MCP permissions and upgrade notes.

### Removed

- Login with CarapaMail passwords still stored in the legacy encrypted format, and detection of pre-`schema_version` SQLite databases. Earlier versions migrated both automatically; when upgrading from a much older version, run 0.9.0-beta.4 once and log in with each account first, or set a new password in `/setup`.

[0.9.0-beta.5]: https://github.com/carapa-ai/carapa-mail/releases/tag/v0.9.0-beta.5
