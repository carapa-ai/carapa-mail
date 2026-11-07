// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { WEBHOOK_ALLOWED_HOSTS } from './config.js';
import { logger } from './logger.js';

const TIMEOUT_MS = 10_000;
/** Delays before the 2nd and 3rd attempt (at most 3 attempts in total). */
const RETRY_DELAYS_MS = [2_000, 10_000];
const SUBJECT_MAX = 300;

/** Metadata of a message that passed the inbound filter (no body, no attachments). */
export interface WebhookMessage {
  accountId: string;
  accountEmail: string;
  messageId: string | null;
  folder: string;
  uid: number | null;
  uidValidity: number | null;
  from: string;
  subject: string;
  date: string | null;
  categories: string[];
}

/** CarapaBrain `POST /events` envelope. */
export function buildWebhookEvent(m: WebhookMessage, now: Date = new Date()) {
  return {
    type: 'webhook_received',
    timestamp: now.toISOString(),
    payload: {
      source: 'carapa-mail',
      event: 'mail.received',
      account: m.accountEmail,
      account_id: m.accountId,
      message_id: m.messageId,
      folder: m.folder,
      uid: m.uid,
      uid_validity: m.uidValidity,
      from: m.from,
      subject: m.subject.slice(0, SUBJECT_MAX),
      date: m.date,
      categories: m.categories,
    },
  };
}

/**
 * Check a webhook URL against the allowlist. Returns an error message, or null when allowed.
 * A bare `host` entry matches any port; `host:port` matches only that port.
 */
export function checkWebhookUrl(rawUrl: string, allowedHosts: string[] = WEBHOOK_ALLOWED_HOSTS): string | null {
  if (allowedHosts.length === 0) return 'Webhooks are disabled: WEBHOOK_ALLOWED_HOSTS is not set';
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return 'Webhook URL is not a valid URL';
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return 'Webhook URL must be http or https';
  const port = url.port || (url.protocol === 'https:' ? '443' : '80');
  const allowed = allowedHosts.some(entry => {
    const m = entry.toLowerCase().match(/^(.*?)(?::(\d+))?$/);
    return !!m && m[1] === url.hostname && (!m[2] || m[2] === port);
  });
  return allowed ? null : `Webhook host ${url.host} is not in WEBHOOK_ALLOWED_HOSTS`;
}

/** Validate webhook fields of an account create/update body. Returns an error message or null. */
export function validateWebhookInput(body: { webhookUrl?: unknown; webhookToken?: unknown }): string | null {
  const { webhookUrl, webhookToken } = body;
  if (webhookUrl !== undefined && typeof webhookUrl !== 'string') return 'webhookUrl must be a string';
  if (webhookToken !== undefined && typeof webhookToken !== 'string') return 'webhookToken must be a string';
  return webhookUrl ? checkWebhookUrl(webhookUrl) : null;
}

export interface SendOptions {
  fetchImpl?: typeof fetch;
  allowedHosts?: string[];
  retryDelaysMs?: number[];
  timeoutMs?: number;
}

export type SendResult = { ok: true; attempts: number } | { ok: false; attempts: number; error: string };

/**
 * POST the event. 2xx = delivered; 3xx (redirects are not followed), 4xx, 5xx, timeouts and network
 * errors are failures and retried, at most 1 + retryDelaysMs.length attempts. Never throws.
 */
export async function sendWebhook(
  url: string,
  token: string,
  event: object,
  opts: SendOptions = {},
): Promise<SendResult> {
  const denied = checkWebhookUrl(url, opts.allowedHosts);
  if (denied) return { ok: false, attempts: 0, error: denied };

  const doFetch = opts.fetchImpl ?? fetch;
  const delays = opts.retryDelaysMs ?? RETRY_DELAYS_MS;
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const body = JSON.stringify(event);

  let error = '';
  for (let attempt = 1; attempt <= delays.length + 1; attempt++) {
    if (attempt > 1) await new Promise(r => setTimeout(r, delays[attempt - 2]));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? TIMEOUT_MS);
    try {
      const res = await doFetch(url, { method: 'POST', headers, body, redirect: 'manual', signal: controller.signal });
      if (res.status >= 200 && res.status < 300) return { ok: true, attempts: attempt };
      error = `HTTP ${res.status}`;
    } catch (e: any) {
      error = e?.name === 'AbortError' ? 'timeout' : String(e?.message || e);
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, attempts: delays.length + 1, error };
}

/**
 * Fire-and-forget delivery for an account's webhook. Never throws and never delays the caller;
 * after the final failure it writes one warn log and one audit entry (the token is never logged).
 */
export function notifyWebhook(
  account: { id: string; webhookUrl: string; webhookToken: string },
  message: WebhookMessage,
  opts: SendOptions = {},
): void {
  if (!account.webhookUrl) return;
  void (async () => {
    const result = await sendWebhook(account.webhookUrl, account.webhookToken, buildWebhookEvent(message), opts);
    if (result.ok) return;
    const detail = `message_id=${message.messageId ?? 'null'} webhook delivery failed after ${result.attempts} attempt(s): ${result.error}`;
    logger.warn('webhook', `[${account.id}] ${detail}`);
    // Attempts = 0 means the destination is not allowed (config problem), not a failed delivery.
    if (result.attempts === 0) return;
    const { logAudit } = await import('./db/index.js');
    await logAudit({
      direction: 'webhook',
      from_addr: message.from,
      to_addr: message.accountEmail,
      subject: message.subject.slice(0, SUBJECT_MAX),
      decision: { action: 'pass', reason: detail, confidence: 1, categories: message.categories },
      latency_ms: 0,
      accountId: account.id,
    });
  })().catch(e => logger.warn('webhook', `[${account.id}] webhook error: ${String(e?.message || e)}`));
}
