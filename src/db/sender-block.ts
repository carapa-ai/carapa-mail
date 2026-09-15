// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { createHash } from 'node:crypto';
import type { DbAdapter } from './adapter.js';
import { validateBlockTarget, matchesBlockedSender, senderRulePattern } from '../email/sender.js';

export async function saveSenderBlock(db: DbAdapter, sender: string, domain?: string): Promise<string> {
  validateBlockTarget(sender, domain);
  const id = 'block-sender-' + createHash('sha256').update(JSON.stringify(domain ? ['domain', domain] : ['sender', sender])).digest('hex');
  const max = await db.queryOne<{ priority: number }>('SELECT MAX(priority) AS priority FROM rules');
  const priority = Math.max(100, (max?.priority ?? 0) + 1);
  await db.run(`INSERT INTO rules (id, type, match_field, match_pattern, priority, direction, created_at)
    VALUES (?, 'block', 'from', ?, ?, 'inbound', ?)
    ON CONFLICT(id) DO UPDATE SET type = 'block', match_pattern = EXCLUDED.match_pattern,
      priority = EXCLUDED.priority, direction = 'inbound'`,
    [id, senderRulePattern(sender, domain), priority, new Date().toISOString()]);
  return id;
}

export async function purgeSenderQuarantine(db: DbAdapter, sender: string, accountId: string, domain?: string): Promise<number> {
  validateBlockTarget(sender, domain);
  const rows = await db.query<{ id: string; from_addr: string }>(
    "SELECT id, from_addr FROM quarantine WHERE account_id = ? AND direction = 'inbound'", [accountId]);
  const ids = rows.filter(row => matchesBlockedSender(row.from_addr, sender, domain)).map(row => row.id);
  for (let offset = 0; offset < ids.length; offset += 100) {
    const batch = ids.slice(offset, offset + 100);
    await db.run(`DELETE FROM quarantine WHERE account_id = ? AND id IN (${batch.map(() => '?').join(',')})`, [accountId, ...batch]);
  }
  return ids.length;
}
