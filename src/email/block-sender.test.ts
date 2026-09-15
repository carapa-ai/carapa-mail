// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { describe, expect, mock, test } from 'bun:test';
import type { ImapFlow } from 'imapflow';
import type { Account } from '../accounts.js';
import { SqliteAdapter } from '../db/sqlite-adapter.js';
import { getCreateTablesSql } from '../db/schema.js';
import { purgeSenderQuarantine, saveSenderBlock } from '../db/sender-block.js';
import { deleteSenderMessages, deleteSenderWithClient } from '../mcp/delete-sender.js';
import { blockSenderAcrossAccounts, startBlockSenderJob, getBlockSenderJob } from './block-sender.js';
import { senderAddress, senderDomain, senderRulePattern, matchesBlockedSender } from './sender.js';
import { deleteBlacklistedMessage } from './delete-blacklisted.js';
import type { FilterRule } from '../types.js';

const sender = 'news+daily@example.com';

describe('block sender', () => {
  test('future sender/domain blacklist matches are expunged, but other filter decisions are not', async () => {
    const remove = mock(async () => true);
    const client = { capabilities: new Map([['UIDPLUS', true]]), messageDelete: remove } as unknown as ImapFlow;
    const rule = { type: 'block', match_field: 'from', direction: 'inbound' } as FilterRule;
    expect(await deleteBlacklistedMessage(client, rule, 42)).toBe(true);
    expect(remove).toHaveBeenCalledWith([42], { uid: true });
    for (const other of [null, { ...rule, type: 'quarantine' }, { ...rule, type: 'allow' }, { ...rule, match_field: 'subject' }, { ...rule, direction: 'outbound' }]) {
      expect(await deleteBlacklistedMessage(client, other as FilterRule | null, 43)).toBe(false);
    }
    expect(remove).toHaveBeenCalledTimes(1);
    remove.mockResolvedValue(false);
    await expect(deleteBlacklistedMessage(client, rule, 44)).rejects.toThrow('did not confirm');
    client.capabilities.clear();
    await expect(deleteBlacklistedMessage(client, rule, 44)).rejects.toThrow('UIDPLUS');
  });

  test('a stalled deletion connection is closed on cancellation and cannot continue deleting', async () => {
    let fetched!: () => void;
    const started = new Promise<void>(resolve => { fetched = resolve; });
    let finishFetch!: (value: unknown[]) => void;
    const remove = mock(async () => true);
    const close = mock(() => {});
    const release = mock(() => {});
    const client = {
      connect: async () => {}, close, capabilities: new Map([['UIDPLUS', true]]),
      list: async () => [{ path: 'INBOX', flags: new Set() }],
      getMailboxLock: async () => ({ release }),
      search: async () => [1],
      fetchAll: () => { fetched(); return new Promise(resolve => { finishFetch = resolve; }); },
      messageDelete: remove,
    } as unknown as ImapFlow;
    const controller = new AbortController();
    const pending = deleteSenderWithClient(client, sender, undefined, controller.signal);
    await started;
    controller.abort(new Error('Cleanup timed out'));
    await expect(pending).rejects.toThrow('Cleanup timed out');
    finishFetch([{ uid: 1, envelope: { from: [{ address: sender }] } }]);
    await Promise.resolve();
    expect(close).toHaveBeenCalled();
    expect(release).toHaveBeenCalledTimes(1);
    expect(remove).not.toHaveBeenCalled();
  });

  test('background start purges quarantine before returning while mailbox cleanup is still pending', async () => {
    let finish!: (value: { deleted: number; failures: [] }) => void;
    let deleting!: () => void;
    const started = new Promise<void>(resolve => { deleting = resolve; });
    const saveRule = mock(async () => 'saved-rule');
    const deps = {
      accounts: () => [{ id: 'background' }] as Account[], saveRule,
      clearScans: async () => 0,
      deleteMessages: () => { deleting(); return new Promise<{ deleted: number; failures: [] }>(resolve => { finish = resolve; }); },
      deleteQuarantine: async () => 1,
    };
    const { job, completion } = await startBlockSenderJob('background@example.com', false, deps);
    expect(job).toMatchObject({ status: 'running', ruleId: 'saved-rule', result: { deleted: 0, quarantineDeleted: 1 } });
    expect(saveRule).toHaveBeenCalledTimes(1);
    await started;
    expect(getBlockSenderJob(job.id)?.currentAccount).toBe('background');
    finish({ deleted: 4, failures: [] });
    await completion;
    expect(getBlockSenderJob(job.id)).toMatchObject({ status: 'complete', result: { deleted: 4, quarantineDeleted: 1 } });
  });
  test('domain mode covers the registrable domain and subdomains but excludes lookalikes and public suffixes', () => {
    const address = 'support@random.delivery.example.co.uk';
    const domain = senderDomain(address)!;
    expect(domain).toBe('example.co.uk');
    expect(senderDomain('support@tenant.github.io')).toBe('tenant.github.io');
    const pattern = new RegExp(senderRulePattern(address, domain), 'i');
    for (const candidate of ['a@example.co.uk', 'b@other.example.co.uk', 'Sender <b@deep.other.example.co.uk>']) {
      expect(matchesBlockedSender(candidate, address, domain)).toBe(true);
      expect(pattern.test(candidate)).toBe(true);
    }
    for (const candidate of ['a@notexample.co.uk', 'a@example.co.uk.evil.com', 'a@other.co.uk']) {
      expect(matchesBlockedSender(candidate, address, domain)).toBe(false);
      expect(pattern.test(candidate)).toBe(false);
    }
    expect(() => senderRulePattern(address, 'co.uk')).toThrow();
  });
  test('creates one persistent exact-sender rule above allow rules and purges only matching account copies', async () => {
    const db = new SqliteAdapter(':memory:');
    try {
      await db.exec(getCreateTablesSql('sqlite'));
      await db.run("INSERT INTO rules (id, type, match_field, match_pattern, priority, direction, created_at) VALUES ('allow', 'allow', 'from', '.*', 100, 'inbound', 'now')");
      const id = await saveSenderBlock(db, sender);
      expect(await saveSenderBlock(db, sender)).toBe(id);
      const rows = await db.query<{ type: string; match_pattern: string; priority: number }>('SELECT * FROM rules ORDER BY priority DESC');
      expect(rows.length).toBe(2);
      expect(rows[0].type).toBe('block');
      expect(rows[0].priority).toBeGreaterThan(100);
      const pattern = new RegExp(rows[0].match_pattern, 'i');
      expect(pattern.test(sender)).toBe(true);
      expect(pattern.test(`Daily Digest <${sender}>`)).toBe(true);
      expect(pattern.test('news+daily@example.com.evil')).toBe(false);
      expect(pattern.test('newsXdaily@example.com')).toBe(false);
      for (const [id, account, from] of [['a', 'one', sender], ['b', 'one', `Digest <${sender}>`], ['c', 'two', sender], ['d', 'one', 'other@example.com']]) {
        await db.run("INSERT INTO quarantine (id, direction, from_addr, to_addr, subject, body_preview, raw_eml, reason, categories, confidence, status, account_id, created_at) VALUES (?, 'inbound', ?, '', '', 'private', ?, '', '[]', 1, 'pending', ?, 'now')", [id, from, Buffer.from('message'), account]);
      }
      expect(await purgeSenderQuarantine(db, sender, 'one')).toBe(2);
      expect((await db.query<{ id: string }>('SELECT id FROM quarantine ORDER BY id')).map(row => row.id)).toEqual(['c', 'd']);
      expect(senderAddress(`Digest <NEWS+DAILY@example.com>`)).toBe(sender);
      expect(senderAddress('a@example.com, b@example.com')).toBeNull();
      expect(senderAddress('a@example.com\r\nBcc: b@example.com')).toBeNull();
    } finally { await db.close(); }
  });

  test('deletes exact sender UIDs across folders without expunging substring or display-name matches', async () => {
    const deleted: { folder: string; uids: number[] }[] = [];
    let folder = '';
    const release = mock(() => {});
    const client = {
      capabilities: new Map([['UIDPLUS', true]]),
      list: async () => [
        { path: 'INBOX', flags: new Set() }, { path: 'Trash', flags: new Set() },
        { path: 'Parent', flags: new Set(['\\Noselect']) },
      ],
      getMailboxLock: async (path: string) => { folder = path; return { release }; },
      search: mock(async () => [1, 2, 3, 4]),
      fetchAll: async () => [
        { uid: 1, envelope: { from: [{ address: sender }] } },
        { uid: 2, envelope: { from: [{ address: sender + '.evil' }] } },
        { uid: 3, envelope: { from: [{ address: 'other@example.com', name: sender }] } },
        { uid: 4, envelope: { from: [{ address: sender }, { address: 'other@example.com' }] } },
      ],
      messageDelete: mock(async (uids: number[], opts: unknown) => {
        expect(opts).toEqual({ uid: true }); deleted.push({ folder, uids }); return true;
      }),
    };
    expect(await deleteSenderMessages(client as unknown as ImapFlow, sender)).toEqual({ deleted: 2, failures: [] });
    expect(deleted).toEqual([{ folder: 'INBOX', uids: [1] }, { folder: 'Trash', uids: [1] }]);
    expect(release).toHaveBeenCalledTimes(2);
    client.capabilities.clear();
    await expect(deleteSenderMessages(client as unknown as ImapFlow, sender)).rejects.toThrow('UIDPLUS');
    expect(client.messageDelete).toHaveBeenCalledTimes(2);
    client.capabilities.set('UIDPLUS', true);
    client.messageDelete.mockResolvedValue(false);
    const failed = await deleteSenderMessages(client as unknown as ImapFlow, sender);
    expect(failed.deleted).toBe(0);
    expect(failed.failures.map(item => item.folder)).toEqual(['INBOX', 'Trash']);
    expect(release).toHaveBeenCalledTimes(4);
  });

  test('purges quarantine before mailbox cleanup and keeps it purged even if a mailbox fails', async () => {
    const order: string[] = [];
    const deps = {
      accounts: () => [{ id: 'one' }, { id: 'two' }] as Account[],
      saveRule: mock(async () => { order.push('rule'); return 'block-rule'; }),
      clearScans: mock(async () => { order.push('clear'); return 1; }),
      deleteMessages: mock(async (account: string) => {
        order.push(account);
        return { deleted: 1, failures: account === 'two' ? [{ folder: 'Trash', error: 'offline' }] : [] };
      }),
      deleteQuarantine: mock(async (_sender: string, account: string) => { order.push('quarantine-' + account); return 1; }),
    };
    const result = await blockSenderAcrossAccounts(sender, deps);
    expect(result).toMatchObject({ blocked: true, deleted: 2, quarantineDeleted: 2 });
    expect(result.failures).toEqual([{ accountId: 'two', error: 'Trash: offline' }]);
    expect(order).toEqual(['rule', 'quarantine-one', 'quarantine-two', 'clear', 'clear', 'one', 'two']);
    deps.deleteMessages.mockResolvedValue({ deleted: 0, failures: [] });
    expect(await blockSenderAcrossAccounts(sender, deps)).toMatchObject({ blocked: true, quarantineDeleted: 2, failures: [] });
    expect(deps.deleteQuarantine).toHaveBeenCalledWith(sender, 'one', undefined);
    expect(deps.deleteQuarantine).toHaveBeenCalledWith(sender, 'two', undefined);
    await blockSenderAcrossAccounts(sender, deps, true);
    expect(deps.saveRule).toHaveBeenLastCalledWith(sender, 'example.com');
    expect(deps.deleteMessages).toHaveBeenCalledWith('two', sender, 'example.com', expect.any(AbortSignal));
    expect(deps.deleteQuarantine).toHaveBeenCalledWith(sender, 'two', 'example.com');
  });

  test('reports a local purge failure while removing other account copies and allows cleanup after entries are gone', async () => {
    const remaining = new Set(['one', 'two']);
    const deps = {
      accounts: () => [{ id: 'one' }, { id: 'two' }] as Account[],
      saveRule: async () => 'retry-rule', clearScans: async () => 0,
      deleteMessages: async () => ({ deleted: 0, failures: [] }),
      deleteQuarantine: mock(async (_sender: string, account: string) => {
        if (account === 'one') throw new Error('database unavailable');
        return remaining.delete(account) ? 1 : 0;
      }),
    };
    const first = await startBlockSenderJob('retry@example.com', true, deps);
    await first.completion;
    expect(first.job.result.quarantineDeleted).toBe(1);
    expect(first.job.status).toBe('partial');
    expect(first.job.result.failures).toEqual([{ accountId: 'one', error: 'Could not delete quarantine copies; retry cleanup' }]);
    deps.deleteQuarantine.mockImplementation(async (_sender, account) => remaining.delete(account) ? 1 : 0);
    const retry = await startBlockSenderJob(first.job.sender, first.job.blockDomain, deps);
    await retry.completion;
    expect(retry.job).toMatchObject({ target: 'example.com', status: 'complete', result: { quarantineDeleted: 1, failures: [] } });
    expect(remaining.size).toBe(0);
  });
});
