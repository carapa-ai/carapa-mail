// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { randomUUID } from 'node:crypto';
import { simpleParser } from 'mailparser';
import { addToWhitelist, clearScans, listQuarantine, getQuarantineEntry } from '../db/index.js';
import { getAccountById } from '../accounts.js';
import { releaseFromQuarantine } from './quarantine.js';
import { relayRawMessage } from '../smtp/relay.js';
import { senderAddress } from './sender.js';
import { logger } from '../logger.js';

import { normalizeWhitelistPattern, matchesWhitelist } from './whitelist-match.js';
export { normalizeWhitelistPattern, matchesWhitelist } from './whitelist-match.js';

// Raw SMTP delivery must not expose Bcc recipients in the delivered headers.
function withoutBccHeader(raw: Buffer): Buffer {
  let separator = '\r\n\r\n';
  let boundary = raw.indexOf(separator);
  if (boundary < 0) { separator = '\n\n'; boundary = raw.indexOf(separator); }
  if (boundary < 0) throw new Error('Stored outgoing message has no header/body separator');
  let skip = false;
  const lines = raw.subarray(0, boundary).toString('latin1').split(/\r?\n/).filter(line => {
    if (!/^[ \t]/.test(line)) skip = /^bcc:/i.test(line);
    return !skip;
  });
  return Buffer.concat([Buffer.from(lines.join(separator === '\n\n' ? '\n' : '\r\n') + separator, 'latin1'), raw.subarray(boundary + separator.length)]);
}

const defaultDependencies = () => ({
  save: addToWhitelist, list: listQuarantine, clear: clearScans,
  release: releaseFromQuarantine, read: getQuarantineEntry, relay: relayRawMessage, account: getAccountById,
});

export interface WhitelistReleaseJob {
  id: string;
  accountIds: string[];
  pattern: string;
  status: 'running' | 'complete' | 'partial';
  released: number;
  relayed: number;
  failures: { accountId: string; entryId?: string; error: string }[];
  finishedAt?: number;
}
const jobs = new Map<string, WhitelistReleaseJob>();
export const getWhitelistReleaseJob = (id: string) => jobs.get(id);

/** Save and release quarantine locally; network deliveries run in the background without retries. */
export async function startWhitelistRelease(accountIds: string[], type: 'email' | 'domain', pattern: string, deps = defaultDependencies(), global = false) {
  pattern = normalizeWhitelistPattern(type, pattern);
  accountIds = [...new Set(accountIds)];
  if (!accountIds.length) throw new Error('No accounts configured');
  for (const id of global ? ['default'] : accountIds) await deps.save(id, type, pattern, 'manual');
  for (const [id, job] of jobs) {
    if (job.finishedAt && Date.now() - job.finishedAt > 3_600_000) jobs.delete(id);
  }
  const job: WhitelistReleaseJob = { id: randomUUID(), accountIds, pattern, status: 'running', released: 0, relayed: 0, failures: [] };
  jobs.set(job.id, job);
  // Claim every matching entry locally before starting any network delivery.
  // Keep only IDs queued; raw message bodies remain in the database.
  const deliveries: { id: string; accountId: string; from: string; direction: 'inbound' | 'outbound' }[] = [];
  for (const accountId of accountIds) {
    try {
      await deps.clear({ accountId, context: 'inbound' });
      await deps.clear({ accountId, context: 'inbound-agent' });
    } catch (error) {
      job.failures.push({ accountId, error: 'Could not clear cached decisions: ' + String(error) });
    }
    try {
      // Snapshot IDs before changing statuses so pagination cannot skip rows.
      const candidates: { id: string; from: string; direction: 'inbound' | 'outbound' }[] = [];
      for (let offset = 0; ; offset += 100) {
        const page = await deps.list('pending', accountId, 100, offset);
        for (const entry of page) {
          if (entry.account_id === accountId && entry.status === 'pending' && matchesWhitelist(entry.from_addr, type, pattern)) {
            candidates.push({ id: entry.id, from: senderAddress(entry.from_addr)!, direction: entry.direction });
          }
        }
        if (page.length < 100) break;
      }
      for (const entry of candidates) {
        try {
          const raw = await deps.release(entry.id);
          if (raw === null) continue; // another release already claimed it
          job.released++;
          if (raw.length) deliveries.push({ ...entry, accountId });
          else if (entry.direction === 'outbound') throw new Error('Outgoing entry released but no stored message is available for delivery');
        } catch (error) {
          job.failures.push({ accountId, entryId: entry.id, error: String(error) });
        }
      }
    } catch (error) {
      job.failures.push({ accountId, error: String(error) });
    }
  }
  const completion = (async () => {
    for (const entry of deliveries) {
      try {
        const stored = await deps.read(entry.id);
        if (!stored || stored.status !== 'released' || stored.account_id !== entry.accountId || stored.direction !== entry.direction) {
          throw new Error('Released message is no longer available for delivery');
        }
        const raw = Buffer.from(stored.raw_eml);
        const account = deps.account(entry.accountId);
        if (!account) throw new Error('Account is no longer configured');
        const parsed = await simpleParser(raw);
        const from = senderAddress(parsed.from?.text || '');
        if (from !== entry.from) throw new Error('Stored message sender does not match quarantine record');
        if (entry.direction === 'outbound') {
          // Explicit manual release: deliver to the recipients in the stored mail.
          const addresses = [parsed.to, parsed.cc, parsed.bcc].flatMap(field => field ? (Array.isArray(field) ? field : [field]) : [])
            .flatMap(field => field.value).map(value => senderAddress(value.address || ''));
          if (!addresses.length || addresses.some(address => !address)) throw new Error('Stored outgoing message has missing or invalid recipients');
          const to = [...new Set(addresses as string[])];
          await deps.relay(withoutBccHeader(raw), { from, to }, account);
        } else {
          // Restore inbound mail only to its owning account, never other recipients.
          await deps.relay(raw, { from, to: [account.email] }, account);
        }
        job.relayed++;
      } catch (error) {
        job.failures.push({ accountId: entry.accountId, entryId: entry.id, error: String(error) });
      }
    }
  })().catch(error => {
    job.failures.push({ accountId: '', error: String(error) });
  }).finally(() => {
    job.status = job.failures.length ? 'partial' : 'complete';
    job.finishedAt = Date.now();
    logger.info('whitelist', `Release ${job.id} ${job.status}: ${job.released} released, ${job.relayed} relayed, ${job.failures.length} failures`);
  });
  return { job, completion };
}
