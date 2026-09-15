// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { describe, expect, test } from 'bun:test';
import type { FilterDecision } from '../types.js';
import { applyInboundPolicy, CONTENT_WARNING, withContentWarning } from './inbound-policy.js';

const newsletter: FilterDecision = {
  action: 'quarantine',
  reason: 'Medium newsletter/digest; marketing content not useful for agent',
  confidence: 0.95,
  categories: ['newsletter', 'marketing'],
  move_to: 'Spam',
};

describe('inbound security-only policy', () => {
  test('allows relevance-only verdicts with a persistent warning and no automatic move', () => {
    for (const context of ['inbound', 'inbound-agent']) {
      for (const action of ['pass', 'reject', 'quarantine'] as const) {
        const decision = applyInboundPolicy({ ...newsletter, action }, context);
        expect(decision.action).toBe('pass');
        expect(decision.move_to).toBeUndefined();
        expect(decision.reason).toContain(CONTENT_WARNING);
        expect(decision.reason).toContain(newsletter.reason);
        // The same stored scan reason accompanies fresh and cached MCP bodies.
        expect(withContentWarning('Original newsletter text', decision.reason))
          .toBe(`[${CONTENT_WARNING}]\n\nOriginal newsletter text`);
      }
    }
  });

  test('preserves mixed threats, unknown risks, unavailable filtering, and outbound decisions', () => {
    for (const threat of ['phishing', 'malware', 'scam', 'prompt_injection', 'data_exfiltration_vector', 'unknown_risk']) {
      const dangerous = { ...newsletter, categories: ['marketing', threat] };
      expect(applyInboundPolicy(dangerous, 'inbound-agent')).toBe(dangerous);
    }
    const unclassified = { ...newsletter, categories: [] };
    const unavailable = { ...newsletter, unavailable: true };
    expect(applyInboundPolicy(unclassified, 'inbound')).toBe(unclassified);
    expect(applyInboundPolicy(unavailable, 'inbound')).toBe(unavailable);
    expect(applyInboundPolicy(newsletter, 'outbound')).toBe(newsletter);
    expect(withContentWarning('Normal message', 'Clean')).toBe('Normal message');
  });
});
