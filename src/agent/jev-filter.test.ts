// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test, describe, mock, beforeEach, afterEach } from 'bun:test';
import * as realConfig from '../config.js';

const mockConfig = {
  ...realConfig,
  AI_FILTER_BACKEND: 'jev',
  JEV_URL: 'http://jev.test',
  JEV_API_KEY: 'k',
  JEV_MODEL: 'auto',
  JEV_CATEGORY_THRESHOLD: 0.5,
  JEV_REJECT_THRESHOLD: 0.85,
  JEV_CHUNK_TOKENS: 350,
  FILTER_TIMEOUT: 200,
  AI_FEATURES_ENABLED: true,
  JEV_REQUIRE_SIGNAL_FOR_QUARANTINE: true,
};
mock.module('../config.js', () => mockConfig);
mock.module('../accounts.js', () => ({ getAccountById: mock(() => null) }));

import { jevToDecision, jevDecide, jevSystemOne, buildJevQuestions, checkJevConnection } from './jev-filter.js';
import { inspectEmail } from './filter.js';

const ans = (choice: string, noul: Record<string, number> = {}, conf = 0.8) => ({
  answers: {
    action: { choice, answer_confidence: conf },
    ...Object.fromEntries(Object.entries(noul).map(([k, v]) => [k, { noul: v }])),
  },
});

describe('jevToDecision', () => {
  test('clean mail passes', () => {
    const d = jevToDecision(ans('pass', { phishing: 0.05, scam: 0.1 }), 'inbound');
    expect(d.action).toBe('pass');
    expect(d.categories).toEqual([]);
    expect(d.confidence).toBe(0.8);
  });
  test('high threat probability floors action to reject', () => {
    const d = jevToDecision(ans('pass', { phishing: 0.9 }), 'inbound');
    expect(d.action).toBe('reject');
    expect(d.categories).toEqual(['phishing']);
    expect(d.reason).toContain('phishing p=0.90');
    expect(d.reason).toContain('threat floor: reject');
  });
  test('mid probability floors to quarantine, never lowers model action', () => {
    expect(jevToDecision(ans('pass', { malware: 0.6 }), 'inbound').action).toBe('quarantine');
    expect(jevToDecision(ans('reject', { malware: 0.6 }), 'inbound').action).toBe('reject');
  });
  describe('quarantine choice needs a supporting threat signal', () => {
    afterEach(() => { mock.module('../config.js', () => mockConfig); });

    test('quarantine choice with all threat probes below threshold passes and says so', () => {
      const d = jevToDecision(ans('quarantine', { phishing: 0.1, scam: 0.2, malware: 0.01, prompt_injection: 0.05, unsolicited_bulk: 0.1 }), 'inbound');
      expect(d.action).toBe('pass');
      expect(d.reason).toBe('JEV: no threat signals — model: quarantine, no supporting signal → pass');
    });
    test('spam signal alone does not support a quarantine choice', () => {
      const d = jevToDecision(ans('quarantine', { unsolicited_bulk: 0.95 }), 'inbound');
      expect(d.action).toBe('pass');
      expect(d.categories).toEqual(['spam']);
    });
    test('threat probe at/above category threshold keeps quarantine for quarantine and pass choices', () => {
      expect(jevToDecision(ans('quarantine', { scam: 0.6 }), 'inbound').action).toBe('quarantine');
      expect(jevToDecision(ans('pass', { scam: 0.6 }), 'inbound').action).toBe('quarantine');
    });
    test('reject choice without signals and reject-level probe still reject', () => {
      expect(jevToDecision(ans('reject'), 'inbound').action).toBe('reject');
      expect(jevToDecision(ans('quarantine', { phishing: 0.9 }), 'inbound').action).toBe('reject');
    });
    test('JEV_REQUIRE_SIGNAL_FOR_QUARANTINE=false trusts the quarantine choice alone', () => {
      mock.module('../config.js', () => ({ ...mockConfig, JEV_REQUIRE_SIGNAL_FOR_QUARANTINE: false }));
      const d = jevToDecision(ans('quarantine', { phishing: 0.1 }), 'inbound');
      expect(d.action).toBe('quarantine');
      expect(d.reason).toBe('JEV: no threat signals — model: quarantine');
    });
  });
  test('unsolicited_bulk maps to spam and does not trigger the floor', () => {
    const d = jevToDecision(ans('pass', { unsolicited_bulk: 0.95 }), 'inbound');
    expect(d.action).toBe('pass');
    expect(d.categories).toEqual(['spam']);
  });
  test('data_exfiltration_vector is a threat only for inbound-agent', () => {
    expect(jevToDecision(ans('pass', { data_exfiltration_vector: 0.9 }), 'inbound').action).toBe('pass');
    expect(jevToDecision(ans('pass', { data_exfiltration_vector: 0.9 }), 'inbound-agent').action).toBe('reject');
  });
  test('missing action answer throws', () => {
    expect(() => jevToDecision({ answers: {} }, 'inbound')).toThrow();
  });
  test('question sets', () => {
    expect(Object.keys(buildJevQuestions('inbound'))).toEqual(['phishing', 'scam', 'malware', 'prompt_injection', 'unsolicited_bulk', 'action']);
    expect(buildJevQuestions('inbound-agent').data_exfiltration_vector).toBeDefined();
    expect(buildJevQuestions('outbound').credential_leak).toBeDefined();
  });
});

describe('transport', () => {
  const realFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = realFetch; });

  const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
    new Response(JSON.stringify(body), { status, headers });

  test('sends state, questions and bearer auth', async () => {
    let seen: any;
    globalThis.fetch = mock(async (url: any, init: any) => {
      seen = { url, init };
      return json(ans('pass'));
    }) as any;
    await jevSystemOne('hello', buildJevQuestions('inbound'));
    expect(seen.url).toBe('http://jev.test/v1/systemone');
    expect(seen.init.headers.authorization).toBe('Bearer k');
    const body = JSON.parse(seen.init.body);
    expect(body.state).toEqual({ body: 'hello' });
    expect(body.model).toBeUndefined();
  });

  test('retries once on 503', async () => {
    let calls = 0;
    globalThis.fetch = mock(async () => {
      calls++;
      return calls === 1 ? json({}, 503, { 'retry-after': '0' }) : json(ans('pass'));
    }) as any;
    const d = await jevDecide('x', 'inbound');
    expect(calls).toBe(2);
    expect(d.action).toBe('pass');
  });

  test('throws on non-2xx', async () => {
    globalThis.fetch = mock(async () => json({ detail: 'bad' }, 422)) as any;
    await expect(jevDecide('x', 'inbound')).rejects.toThrow(/422/);
  });

  test('times out', async () => {
    globalThis.fetch = mock((_u: any, init: any) => new Promise((_r, rej) => {
      init.signal.addEventListener('abort', () => rej(new Error('aborted')));
    })) as any;
    await expect(jevDecide('x', 'inbound')).rejects.toThrow();
  });

  test('connection check is config-only (no network probe)', async () => {
    const fetchMock = mock(async () => json({}, 500));
    globalThis.fetch = fetchMock as any;
    expect((await checkJevConnection()).ok).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('inspectEmail dispatch (jev backend)', () => {
  const realFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = realFetch; });
  const email = (body: string) => ({
    direction: 'inbound' as const, from: 'a@example.com', to: 'b@example.com',
    subject: 's', body, headers: {}, attachments: [],
  });

  test('uses JEV, rejects on threat floor', async () => {
    globalThis.fetch = mock(async () => new Response(JSON.stringify(ans('pass', { phishing: 0.95 })))) as any;
    const d = await inspectEmail(email('verify your password'), 'inbound');
    expect(d.action).toBe('reject');
  });

  test('chunks long bodies with JEV_CHUNK_TOKENS and merges', async () => {
    let calls = 0;
    globalThis.fetch = mock(async () => {
      calls++;
      return new Response(JSON.stringify(ans('pass')));
    }) as any;
    await inspectEmail(email('word '.repeat(1000)), 'inbound'); // 5000 chars > 350*3.5
    expect(calls).toBeGreaterThan(1);
  });

  test('transport failure applies AI_FAIL_ACTION with unavailable flag', async () => {
    globalThis.fetch = mock(async () => new Response('{}', { status: 500 })) as any;
    const d = await inspectEmail(email('hi'), 'inbound');
    expect(d.unavailable).toBe(true);
  });
});
