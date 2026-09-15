// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import addressparser from 'nodemailer/lib/addressparser/index.js';
import { z } from 'zod';
import { getDomain } from 'tldts';

/** Destructive sender actions require one unambiguous mailbox, never a substring. */
export function senderAddress(value: string): string | null {
  if (!value || /[\r\n]/.test(value)) return null;
  const parsed = addressparser(value, { flatten: true });
  if (parsed.length !== 1) return null;
  const address = parsed[0].address.trim().toLowerCase();
  return z.string().email().safeParse(address).success ? address : null;
}

export function senderDomain(sender: string): string | null {
  return getDomain(sender.split('@').pop() || '', { allowPrivateDomains: true });
}

export function validateBlockTarget(sender: string, domain?: string): void {
  if (senderAddress(sender) !== sender || (domain !== undefined && (!domain || senderDomain(sender) !== domain))) {
    throw new Error('Invalid blocking target');
  }
}

export function matchesBlockedSender(value: string, sender: string, domain?: string): boolean {
  const address = senderAddress(value);
  if (!address) return false;
  if (!domain) return address === sender;
  const host = address.split('@').pop()!;
  return host === domain || host.endsWith('.' + domain);
}

export function senderRulePattern(sender: string, domain?: string): string {
  validateBlockTarget(sender, domain);
  const escaped = (domain || sender).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (domain) return `^(?:[^<>]*<\\s*)?[^<>@\\s]+@(?:[^<>@\\s.]+\\.)*${escaped}\\s*>?$`;
  return `^(?:[^<>]*<\\s*)?${escaped}\\s*>?$`;
}
