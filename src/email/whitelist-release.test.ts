// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test, mock } from 'bun:test';
import type { Account } from '../accounts.js';
import type { QuarantineEntry } from '../types.js';
import { startWhitelistRelease, matchesWhitelist, normalizeWhitelistPattern, getWhitelistReleaseJob } from './whitelist-release.js';
import { claimQuarantineRelease } from '../db/index.js';
import { SqliteAdapter } from '../db/sqlite-adapter.js';

test('concurrent release claims return stored bytes exactly once and never claim deleted entries', async () => {
  const db = new SqliteAdapter(':memory:');
  try {
    await db.exec('CREATE TABLE quarantine (id TEXT PRIMARY KEY, raw_eml BLOB, status TEXT, reviewed_at TEXT)');
    await db.run("INSERT INTO quarantine VALUES ('pending', ?, 'pending', NULL), ('deleted', ?, 'deleted', NULL)", [Buffer.from('message'), Buffer.from('deleted message')]);
    const results = await Promise.all([claimQuarantineRelease('pending', db), claimQuarantineRelease('pending', db)]);
    expect(results.filter(Boolean)).toEqual([Buffer.from('message')]);
    expect(await claimQuarantineRelease('deleted', db)).toBeNull();
    expect(await db.queryOne('SELECT status, reviewed_at FROM quarantine WHERE id = ?', ['pending'])).toMatchObject({ status: 'released', reviewed_at: expect.any(String) });
  } finally { await db.close(); }
});

function entry(id: string, account = 'one', from = 'Digest <news@example.com>', raw = ''): QuarantineEntry {
  return { id, account_id: account, from_addr: from, raw_eml: Buffer.from(raw), direction: 'inbound', status: 'pending' } as QuarantineEntry;
}
function dependencies(rows: QuarantineEntry[]) {
  return {
    save: mock(async () => {}),
    clear: mock(async () => 1),
    list: mock(async (_status: string | undefined, account: string | undefined, limit = 100, offset = 0) => rows.filter(e => e.account_id === account && e.status === 'pending').slice(offset, offset + limit)),
    release: mock(async (id: string) => {
      const found = rows.find(e => e.id === id && e.status === 'pending');
      if (!found) return null;
      found.status = 'released';
      return found.raw_eml;
    }),
    account: (id: string) => ({ id, email: id + '@owner.test' }) as Account,
    read: mock(async (id: string) => rows.find(row => row.id === id) || null),
    relay: mock(async () => {}),
  };
}

test('whitelist normalization uses exact addresses and includes subdomains at domain boundaries', () => {
  expect(normalizeWhitelistPattern('email', ' NEWS@Example.com ')).toBe('news@example.com');
  expect(normalizeWhitelistPattern('domain', ' Example.COM ')).toBe('example.com');
  expect(matchesWhitelist('Name <NEWS@example.com>', 'email', 'news@example.com')).toBe(true);
  expect(matchesWhitelist('Other <someone@example.com>', 'domain', 'example.com')).toBe(true);
  expect(matchesWhitelist('Other <a@sub.example.com>', 'domain', 'example.com')).toBe(true);
  for (const from of ['a@notexample.com', 'a@example.com.evil', 'a@example.com, b@example.com']) {
    expect(matchesWhitelist(from, 'domain', 'example.com')).toBe(false);
  }
  for (const pattern of ['*.example.com', '@example.com', 'example.com\r\nTo: other@example.com']) {
    expect(() => normalizeWhitelistPattern('domain', pattern)).toThrow();
  }
});

test('whitelisting xtb.com releases mail.xtb.com across accounts and leaves lookalikes quarantined', async () => {
  const rows = [entry('root', 'one', 'support@xtb.com'), entry('subdomain', 'one', 'XTB <support@mail.xtb.com>'),
    entry('deep', 'two', 'support@eu.mail.xtb.com'), entry('lookalike', 'one', 'support@notxtb.com'),
    entry('suffix', 'two', 'support@mail.xtb.com.evil.test')];
  const deps = dependencies(rows);
  const { job, completion } = await startWhitelistRelease(['one', 'two'], 'domain', 'xtb.com', deps, true);
  expect(job.released).toBe(3);
  expect(rows.filter(row => row.status === 'pending').map(row => row.id)).toEqual(['lookalike', 'suffix']);
  await completion;
  expect(job.failures).toEqual([]);
});

test('releases all matching pages in the specified account, leaving other senders and accounts alone', async () => {
  const rows = Array.from({ length: 205 }, (_, i) => entry('q' + i));
  rows.push(entry('other-account', 'two'), entry('other-sender', 'one', 'other@elsewhere.com'),
    { ...entry('outbound', 'one', 'other@elsewhere.com'), direction: 'outbound' }, { ...entry('already-released'), status: 'released' },
    { ...entry('deleted'), status: 'deleted' });
  const deps = dependencies(rows);
  const { job, completion } = await startWhitelistRelease(['one'], 'domain', 'example.com', deps);
  await completion;
  expect(job).toMatchObject({ status: 'complete', released: 205, relayed: 0, failures: [] });
  expect(deps.save).toHaveBeenCalledWith('one', 'domain', 'example.com', 'manual');
  expect(deps.clear).toHaveBeenCalledWith({ accountId: 'one', context: 'inbound-agent' });
  expect(deps.release).not.toHaveBeenCalledWith('other-account');
  expect(deps.release).not.toHaveBeenCalledWith('other-sender');
  expect(deps.release).not.toHaveBeenCalledWith('outbound');
  expect(deps.relay).not.toHaveBeenCalled();
});

test('admin scope saves all accounts first and returns while matching stored messages are delivered', async () => {
  const raw = 'From: news@example.com\r\nTo: one@owner.test, unrelated@example.com\r\n\r\nHello';
  const deps = dependencies([entry('one-mail', 'one', 'news@example.com', raw), entry('two-mail', 'two')]);
  let deliver!: () => void;
  let started!: () => void;
  const delivering = new Promise<void>(resolve => { started = resolve; });
  deps.relay.mockImplementation(async () => {
    started();
    await new Promise<void>(resolve => { deliver = resolve; });
  });
  const { job, completion } = await startWhitelistRelease(['one', 'two'], 'domain', 'example.com', deps);
  expect(deps.save).toHaveBeenCalledTimes(2);
  expect(job.status).toBe('running');
  expect(job.released).toBe(2);
  await delivering;
  expect(deps.relay).toHaveBeenCalledWith(Buffer.from(raw), { from: 'news@example.com', to: ['one@owner.test'] }, expect.objectContaining({ id: 'one' }));
  deliver();
  await completion;
  expect(getWhitelistReleaseJob(job.id)).toMatchObject({ status: 'complete', released: 2, relayed: 1 });
  const repeat = await startWhitelistRelease(['one', 'two'], 'email', 'news@example.com', deps);
  await repeat.completion;
  expect(repeat.job.released).toBe(0);
  expect(deps.relay).toHaveBeenCalledTimes(1);
});

test('delivery failures are reported, do not retry delivery, and do not prevent other releases', async () => {
  const deps = dependencies([entry('failed', 'one', 'news@example.com', 'From: news@example.com\r\n\r\nHello'), entry('next')]);
  deps.relay.mockRejectedValue(new Error('SMTP unavailable'));
  const { job, completion } = await startWhitelistRelease(['one'], 'email', 'news@example.com', deps);
  await completion;
  expect(job).toMatchObject({ status: 'partial', released: 2, relayed: 0 });
  expect(job.failures).toEqual([{ accountId: 'one', entryId: 'failed', error: 'Error: SMTP unavailable' }]);
  expect(deps.relay).toHaveBeenCalledTimes(1);
});

test('a failed whitelist save starts no release or delivery', async () => {
  const deps = dependencies([entry('pending')]);
  deps.save.mockRejectedValue(new Error('database unavailable'));
  await expect(startWhitelistRelease(['one'], 'email', 'news@example.com', deps)).rejects.toThrow('database unavailable');
  expect(deps.list).not.toHaveBeenCalled();
  expect(deps.release).not.toHaveBeenCalled();
});

test('a global whitelist saves one default entry while releasing matches across all supplied accounts', async () => {
  const deps = dependencies([entry('one-mail', 'one'), entry('two-mail', 'two')]);
  const { job, completion } = await startWhitelistRelease(['one', 'two'], 'email', 'news@example.com', deps, true);
  await completion;
  expect(deps.save).toHaveBeenCalledTimes(1);
  expect(deps.save).toHaveBeenCalledWith('default', 'email', 'news@example.com', 'manual');
  expect(job).toMatchObject({ status: 'complete', released: 2 });
});

test('manually whitelisting softr.ro releases matching outbound mail to recorded recipients exactly once', async () => {
  const raw = Buffer.from('From: Test <test@softr.ro>\r\nTo: Alin <alin@softr.ro>\r\nCc: copy@example.com\r\nBcc: hidden@example.com,\r\n\tsecond-hidden@example.net\r\nSubject: Test\r\n\r\nBody\r\nBcc: this is body text');
  const rows = [{ ...entry('outbound-softr', 'one', 'Test <test@softr.ro>', raw.toString()), direction: 'outbound' as const }, entry('incoming-softr', 'two', 'test@softr.ro')];
  const deps = dependencies(rows);
  const { job, completion } = await startWhitelistRelease(['one', 'two'], 'domain', 'softr.ro', deps, true);
  expect(job.released).toBe(2); // both directions leave quarantine before delivery finishes
  await completion;
  expect(job).toMatchObject({ status: 'complete', relayed: 1, failures: [] });
  expect(deps.relay).toHaveBeenCalledWith(expect.any(Buffer), {
    from: 'test@softr.ro', to: ['alin@softr.ro', 'copy@example.com', 'hidden@example.com', 'second-hidden@example.net'],
  }, expect.objectContaining({ id: 'one' }));
  const delivered = (deps.relay.mock.calls[0] as unknown as [Buffer])[0].toString();
  expect(delivered).not.toContain('hidden@example');
  expect(delivered).toEndWith('Body\r\nBcc: this is body text');
  const again = await startWhitelistRelease(['one', 'two'], 'domain', 'softr.ro', deps, true);
  await again.completion;
  expect(again.job.released).toBe(0);
  expect(deps.relay).toHaveBeenCalledTimes(1);
});

test('outbound entries without recorded recipients report a delivery failure instead of sending to the account owner', async () => {
  const rows = [{ ...entry('no-recipient', 'one', 'test@softr.ro', 'From: test@softr.ro\r\nSubject: Test\r\n\r\nBody'), direction: 'outbound' as const }];
  const deps = dependencies(rows);
  const { job, completion } = await startWhitelistRelease(['one'], 'domain', 'softr.ro', deps);
  await completion;
  expect(job.status).toBe('partial');
  expect(job.failures).toEqual([{ accountId: 'one', entryId: 'no-recipient', error: 'Error: Stored outgoing message has missing or invalid recipients' }]);
  expect(deps.relay).not.toHaveBeenCalled();
});
