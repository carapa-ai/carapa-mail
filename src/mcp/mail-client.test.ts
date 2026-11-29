// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { describe, expect, mock, test } from 'bun:test';
import { Readable } from 'node:stream';
import { simpleParser } from 'mailparser';
import { buildOutboundMessage } from './outbound-message.js';
import { appendDraft, getMessage, listMessages, markMessagesFlagged, markMessagesRead } from './imap-client.js';
import { registerTools } from './tools.js';
import type { Account } from '../accounts.js';

describe('mail client support', () => {
  test('encodes plain text and preserves reply threading, rejecting injected headers', async () => {
    const input = {
      from: 'sender@example.com',
      to: 'recipient@example.com',
      subject: 'Re: România ✓',
      body: 'Salut!\n= literal equals and café.',
      messageId: '<new@example.com>',
      inReplyTo: '<parent@example.com>',
      references: ['<root@example.com>', '<parent@example.com>'],
    };
    const parsed = await simpleParser(await buildOutboundMessage(input));
    expect(parsed.subject).toBe(input.subject);
    expect(parsed.text?.trim()).toBe(input.body);
    expect(parsed.inReplyTo).toBe(input.inReplyTo);
    expect(parsed.references).toEqual(input.references);
    await expect(
      buildOutboundMessage({
        ...input,
        inReplyTo: '<ok@example.com>\r\nBcc: victim@example.com',
      }),
    ).rejects.toThrow();
    await expect(
      buildOutboundMessage({
        ...input,
        references: ['<ok@example.com>\nInjected: yes'],
      }),
    ).rejects.toThrow();
  });

  test('reads decoded MIME and reply metadata without changing IMAP flags', async () => {
    const raw = Buffer.concat([
      Buffer.from('Reply-To: Replies <replies@example.com>\r\n'),
      await buildOutboundMessage({
        from: 'sender@example.com',
        to: 'recipient@example.com',
        subject: 'Unicode',
        body: 'Café = literal',
        messageId: '<message@example.com>',
        references: ['<root@example.com>'],
      }),
    ]);
    const release = mock(() => {});
    const lock = mock(async () => ({ release }));
    const download = mock(async () => ({ content: Readable.from([raw]) }));
    const client = (async () => ({
      mailbox: { uidValidity: 123 },
      getMailboxLock: lock,
      fetchOne: async () => ({
        uid: 7,
        flags: new Set(),
        envelope: { from: [{ address: 'sender@example.com' }] },
      }),
      download,
    })) as unknown as NonNullable<Parameters<typeof getMessage>[3]>;
    const result = await getMessage('INBOX', 7, 'account-a', client);
    expect(result?.message).toMatchObject({
      seen: false,
      body_text: 'Café = literal\n',
      replyTo: 'replies@example.com',
      messageId: '<message@example.com>',
      references: ['<root@example.com>'],
    });
    expect(lock).toHaveBeenCalledWith('INBOX', { readOnly: true });
    expect(download).toHaveBeenCalledTimes(1);
    expect(release).toHaveBeenCalledTimes(1);
  });

  test('changes Seen using UIDs under the requested mailbox lock and releases on failures', async () => {
    const release = mock(() => {});
    const add = mock(async () => true);
    const remove = mock(async () => true);
    const lock = mock(async () => ({ release }));
    const client = mock(async (_account?: string) => ({
      getMailboxLock: lock,
      messageFlagsAdd: add,
      messageFlagsRemove: remove,
    })) as unknown as NonNullable<Parameters<typeof markMessagesRead>[4]>;
    expect(
      await markMessagesRead('INBOX', [12, 27], true, 'account-a', client),
    ).toBe(2);
    expect(
      await markMessagesRead('Archive', [12], false, 'account-b', client),
    ).toBe(1);
    expect(client).toHaveBeenCalledWith('account-b');
    expect(lock).toHaveBeenCalledWith('Archive');
    expect(add).toHaveBeenCalledWith([12, 27], ['\\Seen'], { uid: true });
    expect(remove).toHaveBeenCalledWith([12], ['\\Seen'], { uid: true });
    add.mockImplementation(async () => {
      throw new Error('offline');
    });
    await expect(
      markMessagesRead('INBOX', [12], true, 'account-a', client),
    ).rejects.toThrow('offline');
    expect(release).toHaveBeenCalledTimes(3);
  });

  test('changes Flagged using UIDs under the mailbox lock and releases on failures', async () => {
    const release = mock(() => {});
    const add = mock(async () => true);
    const remove = mock(async () => true);
    const lock = mock(async () => ({ release }));
    const client = mock(async (_account?: string) => ({
      getMailboxLock: lock,
      messageFlagsAdd: add,
      messageFlagsRemove: remove,
    })) as unknown as NonNullable<Parameters<typeof markMessagesFlagged>[4]>;
    expect(await markMessagesFlagged('INBOX', [3, 4], true, 'account-a', client)).toBe(2);
    expect(await markMessagesFlagged('Archive', [3], false, 'account-b', client)).toBe(1);
    expect(lock).toHaveBeenCalledWith('Archive');
    expect(add).toHaveBeenCalledWith([3, 4], ['\\Flagged'], { uid: true });
    expect(remove).toHaveBeenCalledWith([3], ['\\Flagged'], { uid: true });
    add.mockImplementation(async () => false);
    await expect(markMessagesFlagged('INBOX', [3], true, 'account-a', client)).rejects.toThrow('flagged state');
    expect(release).toHaveBeenCalledTimes(3);
  });

  test('list with flagged filter runs a UID search and pages newest first over matches only', async () => {
    const release = mock(() => {});
    const search = mock(async (_q: unknown, _o: unknown) => [5, 9, 12, 20, 31]);
    const fetch = mock((uids: number[], _q: unknown, _o: unknown) =>
      (async function* () {
        for (const uid of uids) {
          yield { uid, flags: new Set(['\\Flagged']), envelope: { subject: `m${uid}` }, bodyStructure: {} };
        }
      })(),
    );
    const client = (async () => ({
      mailbox: { exists: 500 },
      getMailboxLock: async () => ({ release }),
      search,
      fetch,
    })) as unknown as NonNullable<Parameters<typeof listMessages>[5]>;
    const p1 = await listMessages('INBOX', 2, 1, 'a', true, client);
    expect(search).toHaveBeenCalledWith({ all: true, flagged: true }, { uid: true });
    expect(fetch.mock.calls[0][0]).toEqual([20, 31]);
    expect(p1).toMatchObject({ total: 5, totalPages: 3, hasMore: true });
    expect(p1.items.map(i => i.uid)).toEqual([31, 20]);
    expect(p1.items[0].flagged).toBe(true);
    const p3 = await listMessages('INBOX', 2, 3, 'a', false, client);
    expect(search).toHaveBeenLastCalledWith({ all: true, flagged: false }, { uid: true });
    expect(p3.items.map(i => i.uid)).toEqual([5]);
    expect(p3.hasMore).toBe(false);
    expect(release).toHaveBeenCalledTimes(2);
  });

  test('carapamail_mark_flagged keeps token and receive-permission boundaries', async () => {
    const handlers = new Map<string, (args: unknown) => Promise<any>>();
    const resolve = (id: string | undefined) =>
      id === 'forbidden' ? ({ id, mcpReceiveEnabled: true } as Account) : undefined;
    registerTools(
      { tool: (name: string, _d: string, _s: unknown, h: (args: unknown) => Promise<any>) => handlers.set(name, h) } as any,
      ['allowed'],
      'http://mail.test',
      resolve,
    );
    const mark = handlers.get('carapamail_mark_flagged')!;
    const wrong = await mark({ account: 'forbidden', uids: [1], flagged: true });
    expect(wrong.isError).toBe(true);
    expect(wrong.content[0].text).toContain('not accessible with this token');
    const disabled = await mark({ account: 'allowed', uids: [1], flagged: true });
    expect(disabled.isError).toBe(true);
    expect(disabled.content[0].text).toContain('access disabled');
  });

  test('new MCP flag tool retains token and receive-permission boundaries', async () => {
    const handlers = new Map<string, (args: unknown) => Promise<any>>();
    const resolve = (id: string | undefined) =>
      id === 'forbidden'
        ? ({ id, mcpReceiveEnabled: true } as Account)
        : undefined;
    registerTools(
      {
        tool: (
          name: string,
          _description: string,
          _schema: unknown,
          handler: (args: unknown) => Promise<any>,
        ) => handlers.set(name, handler),
      } as any,
      ['allowed'],
      'http://mail.test',
      resolve,
    );
    const mark = handlers.get('carapamail_mark_read')!;
    const wrongAccount = await mark({
      account: 'forbidden',
      folder: 'INBOX',
      uids: [1],
      seen: true,
    });
    expect(wrongAccount.isError).toBe(true);
    expect(wrongAccount.content[0].text).toContain(
      'not accessible with this token',
    );
    const disabled = await mark({ account: 'allowed', uids: [1], seen: true });
    expect(disabled.isError).toBe(true);
    expect(disabled.content[0].text).toContain('access disabled');
  });

  test('appendDraft targets the \\Drafts folder, else creates the fallback, flagging \\Draft \\Seen', async () => {
    const box = (path: string, specialUse?: string) => ({ path, specialUse, flags: new Set<string>() });
    const make = (boxes: ReturnType<typeof box>[]) => {
      const append = mock(async (path: string, _raw: Buffer, _flags: string[]) => ({ destination: path, uid: 42 }));
      const mailboxCreate = mock(async (_path: string) => ({}));
      const client = (async () => ({ list: async () => boxes, append, mailboxCreate })) as unknown as NonNullable<Parameters<typeof appendDraft>[3]>;
      return { append, mailboxCreate, client };
    };
    const raw = Buffer.from('Subject: x\r\n\r\nbody');

    const withSpecial = make([box('INBOX'), box('INBOX.Entwürfe', '\\Drafts')]);
    expect(await appendDraft(raw, 'a', 'Drafts', withSpecial.client)).toEqual({ folder: 'INBOX.Entwürfe', uid: 42 });
    expect(withSpecial.append).toHaveBeenCalledWith('INBOX.Entwürfe', raw, ['\\Draft', '\\Seen']);
    expect(withSpecial.mailboxCreate).not.toHaveBeenCalled();

    const missing = make([box('INBOX')]);
    await appendDraft(raw, 'a', 'Drafts', missing.client);
    expect(missing.mailboxCreate).toHaveBeenCalledWith('Drafts');
    expect(missing.append).toHaveBeenCalledWith('Drafts', raw, ['\\Draft', '\\Seen']);

    const existing = make([box('INBOX'), box('Drafts')]);
    await appendDraft(raw, 'a', 'Drafts', existing.client);
    expect(existing.mailboxCreate).not.toHaveBeenCalled();
  });

  test('carapamail_save_draft needs its own permission and never relays', async () => {
    const handlers = new Map<string, (args: any) => Promise<any>>();
    const accounts: Record<string, Partial<Account>> = {
      off: { id: 'off', email: 'off@example.com', mcpSendEnabled: true, mcpReceiveEnabled: true, mcpDraftEnabled: false, smtp: { user: 'off@example.com' } as Account['smtp'] },
      on: { id: 'on', email: 'on@example.com', mcpSendEnabled: false, mcpDraftEnabled: true, smtp: { user: 'on@example.com' } as Account['smtp'] },
    };
    const resolve = ((id: string | undefined, mode?: string) => {
      const a = id ? accounts[id] : undefined;
      if (!a) return undefined;
      return mode === 'draft' ? (a.mcpDraftEnabled ? a : undefined) : mode === 'send' ? (a.mcpSendEnabled ? a : undefined) : a;
    }) as unknown as NonNullable<Parameters<typeof registerTools>[3]>;
    const append = mock(async (_raw: Buffer, _account: string | undefined, folder: string) => ({ folder, uid: 9 }));
    const audit = mock(async (_entry: unknown) => {});
    registerTools(
      { tool: (name: string, _d: string, _s: unknown, h: (args: unknown) => Promise<any>) => handlers.set(name, h) } as any,
      ['on', 'off'],
      'http://mail.test',
      resolve,
      { appendDraft: append as any, logAudit: audit as any },
    );
    const save = handlers.get('carapamail_save_draft')!;
    const args = { to: 'bob@example.com', subject: 'Re: Hi', body: 'Hello', inReplyTo: '<p@example.com>', references: ['<p@example.com>'] };

    // mcpSendEnabled does not grant drafts
    const denied = await save({ ...args, account: 'off' });
    expect(denied.isError).toBe(true);
    expect(denied.content[0].text).toContain('MCP draft access disabled');
    expect(append).not.toHaveBeenCalled();
    // and draft permission does not grant send
    const send = await handlers.get('carapamail_send')!({ ...args, account: 'on' });
    expect(send.isError).toBe(true);
    expect(send.content[0].text).toContain('MCP send access disabled');

    const ok = await save({ ...args, account: 'on' });
    expect(ok.isError).toBeUndefined();
    const result = JSON.parse(ok.content[0].text);
    expect(result).toMatchObject({ folder: 'Drafts', uid: 9 });
    const parsed = await simpleParser(append.mock.calls[0][0]);
    expect(parsed.subject).toBe('Re: Hi');
    expect(parsed.to).toMatchObject({ text: 'bob@example.com' });
    expect(parsed.inReplyTo).toBe('<p@example.com>');
    expect(parsed.messageId).toBe(result.messageId);
    expect(audit).toHaveBeenCalledTimes(1);
    expect((audit.mock.calls[0][0] as any).decision.action).toBe('draft');
  });
});
