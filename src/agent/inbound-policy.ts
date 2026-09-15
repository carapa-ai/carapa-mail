// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import type { FilterDecision } from '../types.js';

const CONTENT_CATEGORIES = new Set([
  'spam', 'newsletter', 'marketing', 'promotional', 'promotion', 'digest',
]);

export const CONTENT_WARNING = 'Content warning: newsletter, marketing, or unsolicited bulk mail.';

/** Relevance alone cannot block inbound mail. Mixed or unknown risks stay blocked. */
export function applyInboundPolicy(decision: FilterDecision, context: string): FilterDecision {
  if (context !== 'inbound' && context !== 'inbound-agent') return decision;
  if (decision.unavailable || decision.categories.length === 0) return decision;
  if (!decision.categories.every(category =>
    typeof category === 'string' && CONTENT_CATEGORIES.has(category.trim().toLowerCase()),
  )) return decision;

  return {
    ...decision,
    action: 'pass',
    reason: `${CONTENT_WARNING} ${decision.reason}`,
    // Do not move a readable newsletter to Spam because of its content category.
    move_to: undefined,
  };
}

/** Scan reasons persist the notice, including on subsequent cached MCP reads. */
export function withContentWarning(body: string, reason: string | null): string {
  return reason?.includes(CONTENT_WARNING) ? `[${CONTENT_WARNING}]\n\n${body}` : body;
}
