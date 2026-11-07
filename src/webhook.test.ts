// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test, describe } from 'bun:test';
import { buildWebhookEvent, checkWebhookUrl, sendWebhook, validateWebhookInput } from './webhook.js';

const message = {
  accountId: 'acc1',
  accountEmail: 'me@example.com',
  messageId: '<m1@example.com>',
  folder: 'INBOX',
  uid: 123,
  uidValidity: 456,
  from: 'Alice <alice@example.com>',
  subject: 'x'.repeat(500),
  date: '2026-01-01T00:00:00.000Z',
  categories: ['newsletter'],
};

function fakeFetch(...statuses: (number | Error)[]) {
  const calls: { url: string; init: RequestInit }[] = [];
  const impl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const next = statuses[Math.min(calls.length - 1, statuses.length - 1)];
    if (next instanceof Error) throw next;
    return new Response('', { status: next });
  }) as unknown as typeof fetch;
  return { calls, impl };
}

const opts = { allowedHosts: ['hook.test:3100'], retryDelaysMs: [0, 0] };

describe('buildWebhookEvent', () => {
  test('is a metadata-only CarapaBrain envelope with the subject cut to 300 chars', () => {
    const ev = buildWebhookEvent(message, new Date('2026-02-02T00:00:00.000Z'));
    expect(ev.type).toBe('webhook_received');
    expect(ev.timestamp).toBe('2026-02-02T00:00:00.000Z');
    expect(ev.payload).toEqual({
      source: 'carapa-mail',
      event: 'mail.received',
      account: 'me@example.com',
      account_id: 'acc1',
      message_id: '<m1@example.com>',
      folder: 'INBOX',
      uid: 123,
      uid_validity: 456,
      from: 'Alice <alice@example.com>',
      subject: 'x'.repeat(300),
      date: '2026-01-01T00:00:00.000Z',
      categories: ['newsletter'],
    });
    expect(ev.payload).not.toHaveProperty('context');
    expect(ev.payload).not.toHaveProperty('body');
  });

  test('does not leak extra fields passed along with the message', () => {
    const ev = buildWebhookEvent({ ...message, inboxUidValidity: 1, body: 'secret' } as typeof message);
    expect(JSON.stringify(ev)).not.toContain('secret');
    expect(JSON.stringify(ev)).not.toContain('inboxUidValidity');
  });
});

describe('checkWebhookUrl', () => {
  test('rejects everything when the allowlist is empty', () => {
    expect(checkWebhookUrl('http://hook.test:3100/events', [])).not.toBeNull();
  });
  test('accepts listed host:port and bare host, rejects others and non-http(s)', () => {
    expect(checkWebhookUrl('http://hook.test:3100/events', ['hook.test:3100'])).toBeNull();
    expect(checkWebhookUrl('http://hook.test:9999/events', ['hook.test:3100'])).not.toBeNull();
    expect(checkWebhookUrl('http://hook.test:9999/events', ['hook.test'])).toBeNull();
    expect(checkWebhookUrl('https://hook.test/events', ['hook.test:443'])).toBeNull();
    expect(checkWebhookUrl('http://evil.test:3100/', ['hook.test:3100'])).not.toBeNull();
    expect(checkWebhookUrl('ftp://hook.test:3100/', ['hook.test:3100'])).not.toBeNull();
    expect(checkWebhookUrl('not a url', ['hook.test'])).not.toBeNull();
  });
  test('validateWebhookInput allows clearing and rejects when webhooks are disabled', () => {
    expect(validateWebhookInput({})).toBeNull();
    expect(validateWebhookInput({ webhookUrl: '' })).toBeNull();
    // WEBHOOK_ALLOWED_HOSTS is unset in tests
    expect(validateWebhookInput({ webhookUrl: 'http://hook.test:3100/events' })).not.toBeNull();
  });
});

describe('sendWebhook', () => {
  const url = 'http://hook.test:3100/events';

  test('POSTs JSON with bearer token and does not follow redirects', async () => {
    const f = fakeFetch(200);
    const r = await sendWebhook(url, 'tok', buildWebhookEvent(message), { ...opts, fetchImpl: f.impl });
    expect(r).toEqual({ ok: true, attempts: 1 });
    expect(f.calls).toHaveLength(1);
    const init = f.calls[0].init;
    expect(init.method).toBe('POST');
    expect(init.redirect).toBe('manual');
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
    expect((init.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect(JSON.parse(init.body as string).type).toBe('webhook_received');
  });

  test('omits Authorization without a token', async () => {
    const f = fakeFetch(204);
    await sendWebhook(url, '', {}, { ...opts, fetchImpl: f.impl });
    expect((f.calls[0].init.headers as Record<string, string>).Authorization).toBeUndefined();
  });

  test('makes 3 attempts in total on 5xx', async () => {
    const f = fakeFetch(503);
    const r = await sendWebhook(url, 't', {}, { ...opts, fetchImpl: f.impl });
    expect(f.calls).toHaveLength(3);
    expect(r).toEqual({ ok: false, attempts: 3, error: 'HTTP 503' });
  });

  test('treats 3xx as a failure and retries', async () => {
    const f = fakeFetch(302);
    const r = await sendWebhook(url, 't', {}, { ...opts, fetchImpl: f.impl });
    expect(f.calls).toHaveLength(3);
    expect(r.ok).toBe(false);
  });

  test('retries network errors and stops after the first success', async () => {
    const f = fakeFetch(new Error('ECONNREFUSED'), 200);
    const r = await sendWebhook(url, 't', {}, { ...opts, fetchImpl: f.impl });
    expect(r).toEqual({ ok: true, attempts: 2 });
  });

  test('does not send to a host that is not allowed', async () => {
    const f = fakeFetch(200);
    const r = await sendWebhook('http://evil.test/x', 't', {}, { ...opts, fetchImpl: f.impl });
    expect(f.calls).toHaveLength(0);
    expect(r.ok).toBe(false);
  });
});
