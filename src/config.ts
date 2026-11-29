// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import path from 'path';
import fs from 'fs';

// ── Docker Compose file-based secrets ──────────────────────────────────
// Reads from /run/secrets/<name> first, falls back to process.env.
const SECRETS_DIR = process.env.SECRETS_DIR || '/run/secrets';
export function readSecret(envName: string, secretName?: string): string {
  const fileName = secretName || envName.toLowerCase();
  try {
    const val = fs.readFileSync(path.join(SECRETS_DIR, fileName), 'utf8').trim();
    if (val) return val;
  } catch { /* ignore */ }
  return process.env[envName] || '';
}

// Load .env file into process.env
const projectRoot = process.cwd();
const envFile = path.join(projectRoot, '.env');
if (fs.existsSync(envFile)) {
  const envContent = fs.readFileSync(envFile, 'utf-8');
  envContent.split('\n').forEach(line => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx < 1) return;
    const key = trimmed.slice(0, eqIdx).trim();
    let v = trimmed.slice(eqIdx + 1).trim();
    // Strip unquoted inline comments (e.g. VALUE=foo  # comment)
    // Only strip if the # is preceded by whitespace and the value is not quoted
    if (!v.startsWith('"') && !v.startsWith("'")) {
      const commentIdx = v.search(/\s+#/);
      if (commentIdx >= 0) {
        v = v.slice(0, commentIdx).trim();
      }
    }
    if (key && !process.env[key]) {
      process.env[key] = v;
    }
  });
}

// Local proxy ports
export const SMTP_PORT = parseInt(process.env.SMTP_PORT || '2525', 10);
export const IMAP_PROXY_PORT = parseInt(process.env.IMAP_PROXY_PORT || '1993', 10);
export const HTTP_PORT = parseInt(process.env.HTTP_PORT || '3200', 10);
export const BIND_HOST = process.env.BIND_HOST || '127.0.0.1';
export const ALLOW_INSECURE_AUTH = process.env.ALLOW_INSECURE_AUTH === 'true';
export const SMTP_INSECURE_PORT = parseInt(process.env.SMTP_INSECURE_PORT || '0', 10);

// AI filtering
export const ANTHROPIC_AUTH_TOKEN = readSecret('ANTHROPIC_AUTH_TOKEN', 'anthropic_api_key');
export const AI_FEATURES_ENABLED = process.env.AI_FEATURES_ENABLED !== 'false';
export const ANTHROPIC_BASE_URL = process.env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com';
export const ANTHROPIC_MODEL = process.env.ANTHROPIC_MODEL || 'claude-haiku-4-5-20251001';
export const FILTER_CONFIDENCE_THRESHOLD = parseFloat(process.env.FILTER_CONFIDENCE_THRESHOLD || '0.7');

// Optional JEV backend (self-hosted typed-decision protocol; Laya is the local implementation) — replaces the Anthropic LLM filter when selected.
export const AI_FILTER_BACKEND = (process.env.AI_FILTER_BACKEND === 'jev' ? 'jev' : 'anthropic') as 'anthropic' | 'jev';
export const JEV_URL = (process.env.JEV_URL || '').replace(/\/+$/, '');
export const JEV_API_KEY = readSecret('JEV_API_KEY', 'jev_api_key');
export const JEV_MODEL = process.env.JEV_MODEL || 'auto';
/** Path appended to JEV_URL for decisions (Laya and the official TypeSafe API: /v1/systemone). */
export const JEV_ENDPOINT = process.env.JEV_ENDPOINT || '/v1/systemone';
/** Redact PII/secrets before sending to JEV (default true — safe for cloud/relayed servers; set false only for a truly local one). */
export const JEV_REDACT_PII = process.env.JEV_REDACT_PII !== 'false';
export const JEV_CATEGORY_THRESHOLD = parseFloat(process.env.JEV_CATEGORY_THRESHOLD || '0.5');
export const JEV_REJECT_THRESHOLD = parseFloat(process.env.JEV_REJECT_THRESHOLD || '0.85');
/** A model `quarantine` choice with no threat category at/above JEV_CATEGORY_THRESHOLD is downgraded to pass (default true; false = trust the choice alone). */
export const JEV_REQUIRE_SIGNAL_FOR_QUARANTINE = process.env.JEV_REQUIRE_SIGNAL_FOR_QUARANTINE !== 'false';
export const JEV_CHUNK_TOKENS = parseInt(process.env.JEV_CHUNK_TOKENS || '350', 10);

// Per-account webhooks: allowed destinations as `host` (any port) or `host:port`. Empty = webhooks disabled.
export const WEBHOOK_ALLOWED_HOSTS = (process.env.WEBHOOK_ALLOWED_HOSTS || '')
  .split(',').map(h => h.trim().toLowerCase()).filter(Boolean);

// Admin
export const CARAPA_MAIL_TOKEN = readSecret('CARAPA_MAIL_TOKEN', 'carapa_mail_token');
export const ALLOW_SIGNUP = process.env.ALLOW_SIGNUP === 'true';
export const PUBLIC_HOSTNAME = process.env.PUBLIC_HOSTNAME || '';
export const ALLOW_PROMPT_OVERRIDE = process.env.ALLOW_PROMPT_OVERRIDE !== 'false';
export const ALLOW_PROMPT_APPEND = process.env.ALLOW_PROMPT_APPEND !== 'false';

// Encryption (optional — auto-generated if not set)
export const CARAPA_MAIL_ENCRYPTION_KEY = readSecret('CARAPA_MAIL_ENCRYPTION_KEY');

// TLS Certificates (optional — auto-generated if not set)
export const TLS_CERT_PATH = process.env.TLS_CERT_PATH || '';
export const TLS_KEY_PATH = process.env.TLS_KEY_PATH || '';

// MCP server (agent access)
export const MCP_ENABLED = process.env.MCP_ENABLED === 'true';
export const MCP_PORT = parseInt(process.env.MCP_PORT || '3466', 10);
export const MCP_PUBLIC_URL = process.env.MCP_PUBLIC_URL || '';

// TTL for tokenized attachment download links (default 15 minutes).
export const ATTACHMENT_LINK_TTL_MS = parseInt(process.env.ATTACHMENT_LINK_TTL_MS || String(15 * 60 * 1000), 10);

// Folder used by carapamail_save_draft when the account has no \Drafts special-use folder.
export const DRAFTS_FOLDER = process.env.DRAFTS_FOLDER || 'Drafts';

// Behavior
export const AUTO_QUARANTINE = process.env.AUTO_QUARANTINE !== 'false';
export const PII_REDACTION = process.env.PII_REDACTION === 'true';
export const LOG_LEVEL = (process.env.LOG_LEVEL || 'info') as 'debug' | 'info' | 'warn' | 'error';
export const AI_FAIL_ACTION = (process.env.AI_FAIL_ACTION || 'reject') as 'passthrough' | 'quarantine' | 'reject';

// Paths
export const PROJECT_ROOT = projectRoot;
export const STORE_DIR = path.resolve(PROJECT_ROOT, 'store');

// Agent call timeout (ms)
export const FILTER_TIMEOUT = parseInt(process.env.FILTER_TIMEOUT || '30000', 10);
/** Extended thinking for the Anthropic-style filter call: auto (disabled on anthropic.com only) | disabled (always send thinking:disabled) | default (never send). */
export const FILTER_THINKING = process.env.FILTER_THINKING || 'auto';

// Max parallel AI requests (1 = serial queue, safe for local models; higher for Anthropic API)
export const MAX_PARALLEL_AI_CALLS = parseInt(process.env.MAX_PARALLEL_AI_CALLS || '1', 10);

// Maximum tokens per AI chunk (0 = no chunking, send full content)
// Approximate: 1 token ≈ 4 characters. e.g. 4000 tokens ≈ 16000 chars.
export const AGENT_CHUNK_TOKENS = parseInt(process.env.AGENT_CHUNK_TOKENS || '0', 10);

// Inbound scanner
export const INBOUND_SCAN = process.env.INBOUND_SCAN !== 'false';
export const INBOUND_SCAN_INTERVAL = parseInt(process.env.INBOUND_SCAN_INTERVAL || '60000', 10);
export const INCOMING_FOLDER = process.env.INCOMING_FOLDER || 'Incoming';

// Inbound language filter: quarantine human-inbound mail written mostly in other Unicode scripts.
// Comma list of script names (e.g. "Latin" or "Latin,Cyrillic"); empty = off.
export const INBOUND_ALLOWED_SCRIPTS = (process.env.INBOUND_ALLOWED_SCRIPTS || '').split(',').map(s => s.trim()).filter(Boolean);
/** Minimum share (0..1) of letters in disallowed scripts that triggers quarantine. */
export const INBOUND_FOREIGN_SCRIPT_SHARE = parseFloat(process.env.INBOUND_FOREIGN_SCRIPT_SHARE || '0.3');

// External antivirus (e.g. "clamscan --no-summary -")
export const AV_COMMAND = process.env.AV_COMMAND || '';
export const AV_TIMEOUT = parseInt(process.env.AV_TIMEOUT || '30000', 10);

// DKIM verification — when true, penalizes emails with missing/unverifiable authentication
export const DKIM_VERIFY = process.env.DKIM_VERIFY === 'true';

// AI-powered header forensic analysis (extra API call per inbound email)
export const HEADER_ANALYSIS_ENABLED = process.env.HEADER_ANALYSIS_ENABLED !== 'false';

// Strip all remote images from HTML emails (tracking pixel removal is always on)
export const STRIP_REMOTE_IMAGES = process.env.STRIP_REMOTE_IMAGES === 'true';
