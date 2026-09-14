// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { describe, expect, mock, test } from 'bun:test';
import { Readable } from 'node:stream';
import { simpleParser } from 'mailparser';
import { buildOutboundMessage } from './outbound-message.js';
import { getMessage, markMessagesRead } from './imap-client.js';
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
});
