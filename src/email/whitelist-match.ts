// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { senderAddress } from './sender.js';

export function normalizeWhitelistPattern(type: 'email' | 'domain', pattern: string): string {
  const value = pattern.trim().toLowerCase();
  if (type === 'email' ? senderAddress(value) !== value : senderAddress('whitelist@' + value) !== 'whitelist@' + value) {
    throw new Error(type === 'email' ? 'Enter one valid email address' : 'Enter a domain without @ or wildcards');
  }
  return value;
}

export function matchesWhitelist(from: string, type: 'email' | 'domain', pattern: string): boolean {
  const address = senderAddress(from);
  return !!address && (type === 'email' ? address === pattern : whitelistDomainCandidates(address).includes(pattern));
}

/** Exact domain and parent suffixes, preserving dot boundaries. */
export function whitelistDomainCandidates(email: string): string[] {
  const address = senderAddress(email);
  if (!address) return [];
  const labels = address.split('@')[1].split('.');
  return labels.map((_, index) => labels.slice(index).join('.'));
}
