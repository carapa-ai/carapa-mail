// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { getAllAccounts } from '../accounts.js';
import { blockSenderRule, clearScans, deleteQuarantineFromSender } from '../db/index.js';
import { deleteMessagesFromSender } from '../mcp/imap-client.js';
import { senderDomain, validateBlockTarget } from './sender.js';
import { abortable } from './abortable.js';
import { randomUUID } from 'node:crypto';
import { logger } from '../logger.js';

const defaults = {
  accounts: getAllAccounts,
  saveRule: blockSenderRule,
  clearScans,
  deleteMessages: deleteMessagesFromSender,
  deleteQuarantine: deleteQuarantineFromSender,
};
type Dependencies = typeof defaults;
interface CleanupResult {
  sender: string;
  ruleId: string;
  blocked: boolean;
  deleted: number;
  quarantineDeleted: number;
  failures: { accountId: string; error: string }[];
}
interface CleanupOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  accountTimeoutMs?: number;
  onProgress?: (completedAccounts: number, totalAccounts: number, currentAccount: string) => void;
}
const running = new Set<string>();

function blockTarget(sender: string, blockDomain: boolean) {
  const domain = blockDomain ? senderDomain(sender) || undefined : undefined;
  if (blockDomain && !domain) throw new Error('No registrable domain found for this sender');
  validateBlockTarget(sender, domain);
  return { domain, key: domain || sender };
}

/** Local preparation is independent of mailbox connectivity or deletion results. */
async function prepareBlock(sender: string, domain: string | undefined, accounts: ReturnType<typeof getAllAccounts>, deps: Dependencies, signal: AbortSignal): Promise<CleanupResult> {
  if (!accounts.length) throw new Error('No accounts configured');
  const ruleId = await abortable(signal, () => deps.saveRule(sender, domain));
  const result: CleanupResult = { sender, ruleId, blocked: true, deleted: 0, quarantineDeleted: 0, failures: [] };
  for (const account of accounts) {
    try {
      result.quarantineDeleted += await abortable(signal, () => deps.deleteQuarantine(sender, account.id, domain));
    } catch {
      result.failures.push({ accountId: account.id, error: 'Could not delete quarantine copies; retry cleanup' });
    }
  }
  return result;
}

async function cleanupMailboxes(sender: string, domain: string | undefined, accounts: ReturnType<typeof getAllAccounts>, deps: Dependencies, result: CleanupResult, options: CleanupOptions = {}): Promise<CleanupResult> {
  const deadline = AbortSignal.timeout(options.timeoutMs ?? 120_000);
  const signal = options.signal ? AbortSignal.any([options.signal, deadline]) : deadline;
  try {
    // A global block must take precedence over prior passes in both read paths.
    await abortable(signal, () => deps.clearScans({ context: 'inbound', includePass: true }));
    await abortable(signal, () => deps.clearScans({ context: 'inbound-agent', includePass: true }));
  } catch {
    result.failures.push({ accountId: '', error: 'Could not clear old scan verdicts; retry cleanup' });
    return result;
  }
  let completedAccounts = 0;
  for (const account of accounts) {
    if (signal.aborted) {
      result.failures.push({ accountId: '', error: 'Cleanup time limit reached; remaining accounts were not checked' });
      break;
    }
    options.onProgress?.(completedAccounts, accounts.length, account.id);
    const accountSignal = AbortSignal.any([signal, AbortSignal.timeout(options.accountTimeoutMs ?? 30_000)]);
    try {
      const deletion = await abortable(accountSignal, () => deps.deleteMessages(account.id, sender, domain, accountSignal));
      result.deleted += deletion.deleted;
      for (const failure of deletion.failures) {
        result.failures.push({ accountId: account.id, error: `${failure.folder}: ${failure.error}` });
      }
    } catch (error) {
      result.failures.push({ accountId: account.id, error: accountSignal.aborted ? 'Cleanup timed out; some deletions may already have completed' : error instanceof Error ? error.message : String(error) });
    }
    options.onProgress?.(++completedAccounts, accounts.length, '');
  }
  return result;
}

export async function blockSenderAcrossAccounts(sender: string, deps = defaults, blockDomain = false, options: CleanupOptions = {}) {
  const { domain, key } = blockTarget(sender, blockDomain);
  if (running.has(key)) throw new Error('Cleanup for this target is already running');
  running.add(key);
  try {
    const accounts = deps.accounts();
    const signal = options.signal || AbortSignal.timeout(10_000);
    const result = await prepareBlock(sender, domain, accounts, deps, signal);
    return await cleanupMailboxes(sender, domain, accounts, deps, result, options);
  } finally {
    running.delete(key);
  }
}

export interface BlockSenderJob {
  id: string;
  sender: string;
  blockDomain: boolean;
  target: string;
  ruleId: string;
  status: 'running' | 'complete' | 'partial';
  completedAccounts: number;
  totalAccounts: number;
  currentAccount: string;
  result: CleanupResult;
  error?: string;
  finishedAt?: number;
}

const jobs = new Map<string, BlockSenderJob>();

export function getBlockSenderJob(id: string): BlockSenderJob | null {
  return jobs.get(id) || null;
}

/** Persist the block and purge quarantine before returning; IMAP runs independently. */
export async function startBlockSenderJob(sender: string, blockDomain = false, deps = defaults) {
  const { domain, key } = blockTarget(sender, blockDomain);
  if (running.has(key)) throw new Error('Cleanup for this target is already running');
  running.add(key);
  try {
    const accounts = deps.accounts();
    const result = await prepareBlock(sender, domain, accounts, deps, AbortSignal.timeout(10_000));
    for (const [id, previous] of jobs) {
      if (previous.finishedAt && Date.now() - previous.finishedAt > 3_600_000) jobs.delete(id);
    }
    const job: BlockSenderJob = {
      id: randomUUID(), sender, blockDomain, target: key, ruleId: result.ruleId, status: 'running',
      completedAccounts: 0, totalAccounts: accounts.length, currentAccount: '', result,
    };
    jobs.set(job.id, job);
    const completion = cleanupMailboxes(sender, domain, accounts, deps, result, {
      onProgress: (completedAccounts, totalAccounts, currentAccount) => {
        Object.assign(job, { completedAccounts, totalAccounts, currentAccount });
      },
    }).then(result => {
      job.status = result.failures.length ? 'partial' : 'complete';
    }).catch(error => {
      job.status = 'partial';
      job.error = error instanceof Error ? error.message : String(error);
    }).finally(() => {
      running.delete(key);
      job.finishedAt = Date.now();
      job.currentAccount = '';
      logger.info('block-sender', `Cleanup ${job.id} ${job.status}: ${job.result.deleted} confirmed mailbox deletions, ${job.result.quarantineDeleted} quarantine entries removed`);
    });
    return { job, completion };
  } catch (error) {
    running.delete(key);
    throw error;
  }
}
