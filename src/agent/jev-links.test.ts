// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { describe, test, expect, beforeAll, afterAll } from 'bun:test';
import { existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { analyzeLinks, verdictForDomain } from './jev-links.js';

const CACHE_PATH = join(process.cwd(), 'store', 'jev-domain-verdicts.json');

beforeAll(() => {
  if (existsSync(CACHE_PATH)) rmSync(CACHE_PATH);
});
afterAll(() => {
  if (existsSync(CACHE_PATH)) rmSync(CACHE_PATH);
});

describe('jev-links', () => {
  test('no URLs → body unchanged, no section', () => {
    const r = analyzeLinks('Hallo, kein Link hier.');
    expect(r.strippedBody).toBe('Hallo, kein Link hier.');
    expect(r.linkSection).toBeNull();
  });

  test('URLs replaced with [link N] placeholders', () => {
    const body = 'Beleg: https://dashboard.stripe.com/receipts/rcpt_1 und https://github.com/x/y';
    const r = analyzeLinks(body);
    expect(r.strippedBody).toBe('Beleg: [link 1] und [link 2]');
    expect(r.strippedBody).not.toContain('https://');
    expect(r.linkSection).toContain('1. dashboard.stripe.com (no risk found)');
    expect(r.linkSection).toContain('2. github.com (no risk found)');
  });

  test('risky domains are flagged with reasons', () => {
    const r = analyzeLinks('Klicke hier: http://krypto-gewinne-jetzt.xyz/claim');
    expect(r.strippedBody).toBe('Klicke hier: [link 1]');
    expect(r.linkSection).toContain('krypto-gewinne-jetzt.xyz (risk:');
    expect(r.linkSection).not.toContain('(no risk found)');
  });

  test('domain verdicts are cached', () => {
    const a = verdictForDomain('amazon.de');
    const b = verdictForDomain('amazon.de');
    expect(a.trusted).toBe(true);
    expect(b.checkedAt).toBe(a.checkedAt); // cache hit, not re-analyzed
    expect(existsSync(CACHE_PATH)).toBe(true);
  });
});
