// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import type { ImapFlow } from 'imapflow';
import { validateBlockTarget, matchesBlockedSender } from '../email/sender.js';
import { abortable } from '../email/abortable.js';

export interface SenderDeletionResult {
  deleted: number;
  failures: { folder: string; error: string }[];
}

/** Called by the authenticated admin action, not exposed as an agent MCP tool. */
export async function deleteSenderMessages(client: ImapFlow, sender: string, domain?: string, signal?: AbortSignal): Promise<SenderDeletionResult> {
  validateBlockTarget(sender, domain);
  signal?.throwIfAborted();
  // ImapFlow otherwise falls back to EXPUNGE, deleting unrelated \Deleted mail.
  if (!client.capabilities.has('UIDPLUS')) {
    throw new Error('This server does not support deleting only the selected messages (UIDPLUS required)');
  }
  const result: SenderDeletionResult = { deleted: 0, failures: [] };
  const folders = await abortable(signal, () => client.list());
  for (const folder of folders) {
    signal?.throwIfAborted();
    if (folder.flags.has('\\Noselect') || folder.flags.has('\\NonExistent')) continue;
    try {
      const lock = await abortable(signal, () => client.getMailboxLock(folder.path));
      try {
        if (client.mailbox && client.mailbox.readOnly) throw new Error('Folder is read-only');
        // IMAP FROM search is a substring match. Verify actual envelope mailboxes
        // before deleting, including display-name and similar-domain candidates.
        const candidates = await abortable(signal, () => client.search({ from: domain || sender }, { uid: true }));
        if (candidates === false) throw new Error('Server did not complete the sender search');
        if (!candidates.length) continue;
        for (let offset = 0; offset < candidates.length; offset += 100) {
          const messages = await abortable(signal, () => client.fetchAll(candidates.slice(offset, offset + 100), { envelope: true, uid: true }, { uid: true }));
          const uids = messages.filter(message => {
            const from = message.envelope?.from;
            return from?.length === 1 && matchesBlockedSender(from[0].address || '', sender, domain);
          }).map(message => message.uid);
          if (!uids.length) continue;
          if (!await abortable(signal, () => client.messageDelete(uids, { uid: true }))) throw new Error('Server did not confirm deletion');
          result.deleted += uids.length;
        }
      } finally {
        lock.release();
      }
    } catch (error) {
      signal?.throwIfAborted();
      result.failures.push({ folder: folder.path, error: error instanceof Error ? error.message : String(error) });
    }
  }
  return result;
}

/** Bulk cleanup owns this connection, so timeout never disrupts pooled readers. */
export async function deleteSenderWithClient(client: ImapFlow, sender: string, domain?: string, signal = AbortSignal.timeout(30_000)) {
  const close = () => client.close();
  signal.addEventListener('abort', close, { once: true });
  try {
    await abortable(signal, () => client.connect());
    return await deleteSenderMessages(client, sender, domain, signal);
  } finally {
    signal.removeEventListener('abort', close);
    client.close();
  }
}
