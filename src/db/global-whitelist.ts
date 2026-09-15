// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { randomUUID } from 'node:crypto';
import type { DbAdapter } from './adapter.js';

/** Consolidate the previous all-account manual copies; preserve partial scopes. */
export async function consolidateGlobalWhitelist(db: DbAdapter): Promise<void> {
  const accounts = await db.query<{ id: string }>('SELECT id FROM accounts');
  const rows = await db.query<{ account_id: string; type: string; pattern: string; created_at: string }>("SELECT account_id, type, pattern, created_at FROM whitelist WHERE source = 'manual'");
  const groups = new Map<string, typeof rows>();
  for (const row of rows) {
    const key = JSON.stringify([row.type, row.pattern]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(row);
  }
  for (const entries of groups.values()) {
    const global = entries.find(row => row.account_id === 'default');
    if (!global && !(accounts.length > 1 && accounts.every(account => entries.some(row => row.account_id === account.id)))) continue;
    const row = global || entries[0];
    await db.run(`INSERT INTO whitelist (id, account_id, type, pattern, source, created_at)
      VALUES (?, 'default', ?, ?, 'manual', ?)
      ON CONFLICT(account_id, type, pattern) DO NOTHING`,
      ['wl-' + randomUUID(), row.type, row.pattern, row.created_at]);
    await db.run("DELETE FROM whitelist WHERE account_id <> 'default' AND source = 'manual' AND type = ? AND pattern = ?", [row.type, row.pattern]);
  }
  // Old default entries now apply globally; discard old blocking verdicts once.
  const global = await db.queryOne("SELECT id FROM whitelist WHERE account_id = 'default'");
  if (global) await db.run("DELETE FROM message_scans WHERE context IN ('inbound', 'inbound-agent') AND action <> 'pass'");
}
