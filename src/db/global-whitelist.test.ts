// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test } from 'bun:test';
import { SqliteAdapter } from './sqlite-adapter.js';
import { runMigrations } from './migrations.js';
import { isWhitelisted } from './index.js';

test('upgrade consolidates all-account manual copies, preserves private scopes, and honors global entries for future accounts', async () => {
  const db = new SqliteAdapter(':memory:');
  try {
    await db.exec(`
      CREATE TABLE schema_version (version INTEGER NOT NULL);
      INSERT INTO schema_version VALUES (11);
      CREATE TABLE accounts (id TEXT PRIMARY KEY);
      INSERT INTO accounts VALUES ('one'), ('two'), ('three'), ('four');
      CREATE TABLE whitelist (id TEXT PRIMARY KEY, account_id TEXT, type TEXT, pattern TEXT, source TEXT, created_at TEXT, UNIQUE(account_id, type, pattern));
      CREATE TABLE message_scans (context TEXT, action TEXT);
      INSERT INTO message_scans VALUES ('inbound', 'reject'), ('inbound-agent', 'quarantine'), ('inbound', 'pass'), ('outbound', 'reject');
    `);
    for (const account of ['one', 'two', 'three', 'four']) {
      await db.run("INSERT INTO whitelist VALUES (?, ?, 'domain', 'shared.example.com', 'manual', '2026-09-15')", ['shared-' + account, account]);
    }
    await db.run("INSERT INTO whitelist VALUES ('legacy', 'default', 'domain', 'legacy.example.com', 'manual', '2026-09-01')");
    await db.run("INSERT INTO whitelist VALUES ('private', 'one', 'email', 'private@example.com', 'manual', '2026-09-01')");
    await db.run("INSERT INTO whitelist VALUES ('outbound', 'one', 'domain', 'contact.example.com', 'outbound', '2026-09-01')");
    await runMigrations(db, 'sqlite');
    await runMigrations(db, 'sqlite');
    const rows = await db.query<{ account_id: string; pattern: string; source: string }>('SELECT account_id, pattern, source FROM whitelist ORDER BY pattern');
    expect(rows).toHaveLength(4);
    expect(rows.find(row => row.pattern === 'shared.example.com')?.account_id).toBe('default');
    expect(rows.find(row => row.pattern === 'private@example.com')?.account_id).toBe('one');
    expect(rows.find(row => row.pattern === 'contact.example.com')?.source).toBe('outbound');
    expect(await isWhitelisted('future-account', 'NEWS@shared.example.com', db)).toBe(true);
    expect(await isWhitelisted('future-account', 'news@legacy.example.com', db)).toBe(true);
    expect(await isWhitelisted('one', 'private@example.com', db)).toBe(true);
    expect(await isWhitelisted('two', 'private@example.com', db)).toBe(false);
    expect(await isWhitelisted('one', 'news@sub.shared.example.com', db)).toBe(true);
    expect(await isWhitelisted('one', 'news@notshared.example.com', db)).toBe(false);
    expect(await isWhitelisted('one', 'news@shared.example.com.evil.test', db)).toBe(false);
    expect(await isWhitelisted('one', 'Private Person <PRIVATE@example.com>', db)).toBe(true);
    expect(await isWhitelisted('two', 'Private Person <private@example.com>', db)).toBe(false);
    expect(await isWhitelisted('one', 'Some One <news@sub.shared.example.com>', db)).toBe(true);
    for (const bad of ['', 'private@example.com\nnews@shared.example.com', 'private@example.com, news@shared.example.com']) {
      expect(await isWhitelisted('one', bad, db)).toBe(false);
    }
    expect(await db.query('SELECT * FROM message_scans')).toEqual([{ context: 'inbound', action: 'pass' }, { context: 'outbound', action: 'reject' }]);
  } finally { await db.close(); }
});
