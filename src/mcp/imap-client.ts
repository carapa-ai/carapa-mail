// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { ImapFlow, type FetchMessageObject } from 'imapflow';
import { IMAP_PROXY_PORT } from '../config.js';
import { getAllAccounts, getAccountById, getAccountByEmail, type Account } from '../accounts.js';
import { sanitizeBody, sanitizeHtml } from '../imap/sanitizer.js';
import { simpleParser } from 'mailparser';
import { parseHeaders, SECURITY_HEADERS } from '../email/parser.js';
import { htmlToText } from '../email/html-text.js';
import { logger } from '../logger.js';
import { imapCompressionOptions } from '../imap-options.js';
import { deleteSenderWithClient } from './delete-sender.js';


// Per-account client pool
const clients = new Map<string, ImapFlow>();
const connecting = new Set<string>();

function createClient(account: Account, pooled = true): ImapFlow {
  // Connect directly to upstream to avoid needing the plaintext localPassword
  // which is now hashed for security.
  const client = new ImapFlow({
    host: account.imap.host,
    port: account.imap.port,
    secure: account.imap.port === 993,
    auth: {
      user: account.imap.user,
      pass: account.imap.pass,
    },
    logger: false,
    ...imapCompressionOptions(account.imap.host),
    disableAutoIdle: true,
    ...(pooled ? {} : { connectionTimeout: 10_000, greetingTimeout: 10_000, socketTimeout: 15_000 }),
    tls: {
      rejectUnauthorized: true,
    },
  });
  client.on('error', (err: Error) => {
    logger.error('mcp-imap', `[${account.id}] IMAP error: ${err.message}`);
    if (pooled) clients.delete(account.id);
  });
  return client;
}

export type McpMode = 'receive' | 'send' | 'delete' | 'draft';

const MODE_FLAG = {
  receive: 'mcpReceiveEnabled',
  send: 'mcpSendEnabled',
  delete: 'mcpDeleteEnabled',
  draft: 'mcpDraftEnabled',
} as const satisfies Record<McpMode, keyof Account>;

function modeAllowed(account: Account, mode: McpMode): boolean {
  return account[MODE_FLAG[mode]];
}

/**
 * Resolve an account identifier (ID or email) to an Account.
 * When mode is specified, only returns accounts with the corresponding MCP flag enabled.
 * Falls back to the first eligible account if not specified.
 */
export function resolveAccount(accountIdOrEmail?: string, mode?: McpMode): Account | undefined {
  if (!accountIdOrEmail) {
    if (!mode) return getAllAccounts()[0];
    return getAllAccounts().find(a => modeAllowed(a, mode));
  }
  const account = getAccountById(accountIdOrEmail) || getAccountByEmail(accountIdOrEmail);
  if (!account || !mode) return account;
  if (!modeAllowed(account, mode)) return undefined;
  return account;
}

async function getClient(accountId?: string): Promise<ImapFlow> {
  const account = resolveAccount(accountId);
  if (!account) throw new Error('No accounts configured');

  const id = account.id;
  const existing = clients.get(id);
  if (existing?.usable) return existing;

  if (connecting.has(id)) {
    // Wait for ongoing connection
    await new Promise(r => setTimeout(r, 500));
    const c = clients.get(id);
    if (c?.usable) return c;
  }

  connecting.add(id);
  try {
    const old = clients.get(id);
    if (old) {
      try { old.close(); } catch { }
    }
    const client = createClient(account);
    await client.connect();
    client.on('close', () => { clients.delete(id); });
    clients.set(id, client);
    return client;
  } finally {
    connecting.delete(id);
  }
}

export interface EmailSummary {
  uid: number;
  from: string;
  to: string;
  subject: string;
  date: string;
  seen: boolean;
  flagged: boolean;
  attachment_count: number;
}

export interface EmailDetail extends EmailSummary {
  cc: string;
  replyTo: string;
  messageId: string;
  references: string[];
  body_text: string;
  attachments: { name: string; type: string; size: number }[];
  rawHeaders: Record<string, string>;
}

export interface FolderInfo {
  name: string;
  path: string;
  total: number;
  unseen: number;
  specialUse?: string;
}

function formatAddress(addrs?: { name?: string; address?: string }[]): string {
  if (!addrs?.length) return '';
  return addrs.map(a => a.name ? `${a.name} <${a.address}>` : a.address || '').join(', ');
}


function findAttachments(structure: any): { name: string; type: string; size: number }[] {
  const result: { name: string; type: string; size: number }[] = [];
  if (!structure) return result;
  if (structure.disposition === 'attachment' || (structure.dispositionParameters?.filename)) {
    result.push({
      name: structure.dispositionParameters?.filename || structure.parameters?.name || 'unknown',
      type: structure.type || 'application/octet-stream',
      size: structure.size || 0,
    });
  }
  if (structure.childNodes) {
    for (const child of structure.childNodes) {
      result.push(...findAttachments(child));
    }
  }
  return result;
}

export async function listFolders(accountId?: string): Promise<FolderInfo[]> {
  const c = await getClient(accountId);
  const mailboxes = await c.list({
    statusQuery: { messages: true, unseen: true },
  });
  return mailboxes
    .filter(m => !m.flags.has('\\Noselect'))
    .map(m => ({
      name: m.name,
      path: m.path,
      total: m.status?.messages ?? 0,
      unseen: m.status?.unseen ?? 0,
      specialUse: m.specialUse,
    }));
}

export interface PaginatedResult<T> {
  items: T[];
  total: number;
  page: number;
  totalPages: number;
  hasMore: boolean;
}

function toSummary(msg: FetchMessageObject): EmailSummary {
  return {
    uid: msg.uid,
    from: formatAddress(msg.envelope?.from),
    to: formatAddress(msg.envelope?.to),
    subject: msg.envelope?.subject || '',
    date: msg.envelope?.date?.toISOString() || '',
    seen: msg.flags?.has('\\Seen') || false,
    flagged: msg.flags?.has('\\Flagged') || false,
    attachment_count: findAttachments(msg.bodyStructure).length,
  };
}

/** Page over a UID search result (ascending UIDs), newest first. Caller holds the mailbox lock. */
async function fetchUidPage(c: ImapFlow, uids: number[], limit: number, page: number): Promise<PaginatedResult<EmailSummary>> {
  if (uids.length === 0) return { items: [], total: 0, page, totalPages: 1, hasMore: false };

  const total = uids.length;
  const totalPages = Math.max(1, Math.ceil(total / limit));

  // UIDs are in ascending order; slice from end for newest-first pagination
  const end = total - (page - 1) * limit;
  const start = Math.max(0, end - limit);
  if (end <= 0) return { items: [], total, page, totalPages, hasMore: false };

  const messages: EmailSummary[] = [];
  for await (const msg of c.fetch(uids.slice(start, end), { envelope: true, flags: true, bodyStructure: true, uid: true }, { uid: true })) {
    messages.push(toSummary(msg));
  }
  return { items: messages.reverse(), total, page, totalPages, hasMore: page < totalPages };
}

export async function listMessages(
  folder: string,
  limit: number,
  page: number,
  accountId?: string,
  flagged?: boolean,
  clientForAccount: typeof getClient = getClient,
): Promise<PaginatedResult<EmailSummary>> {
  const c = await clientForAccount(accountId);
  const lock = await c.getMailboxLock(folder, { readOnly: true });
  try {
    if (flagged !== undefined) {
      const uids = await c.search({ all: true, flagged }, { uid: true });
      return await fetchUidPage(c, uids || [], limit, page);
    }
    const total = c.mailbox ? c.mailbox.exists : 0;
    const totalPages = Math.max(1, Math.ceil(total / limit));
    if (total === 0) return { items: [], total: 0, page, totalPages: 1, hasMore: false };

    // Fetch newest first: sequence range from end
    const end = total - (page - 1) * limit;
    const start = Math.max(1, end - limit + 1);
    if (end < 1) return { items: [], total, page, totalPages, hasMore: false };

    const messages: EmailSummary[] = [];
    for await (const msg of c.fetch(`${start}:${end}`, { envelope: true, flags: true, bodyStructure: true, uid: true })) {
      messages.push(toSummary(msg));
    }
    // Return newest first
    return { items: messages.reverse(), total, page, totalPages, hasMore: page < totalPages };
  } finally {
    lock.release();
  }
}

export interface GetMessageResult {
  message: EmailDetail;
  uidValidity: number;
  rawSource: Buffer;
}

export async function getMessage(folder: string, uid: number, accountId?: string, clientForAccount: typeof getClient = getClient): Promise<GetMessageResult | null> {
  const c = await clientForAccount(accountId);
  const lock = await c.getMailboxLock(folder, { readOnly: true });
  try {
    const mailbox = c.mailbox;
    const uidValidity = mailbox && typeof mailbox === 'object' ? Number(mailbox.uidValidity ?? 0) : 0;

    const msg = await c.fetchOne(String(uid), {
      envelope: true,
      flags: true,
      bodyStructure: true,
      headers: [...SECURITY_HEADERS, 'message-id', 'references'],
      uid: true,
    }, { uid: true });

    if (!msg) return null;

    // Parse security-relevant headers
    const rawHeaders = msg.headers ? parseHeaders(msg.headers) : {};

    // Download full RFC822 source first — needed for attachment scanning and as a body
    // fallback. imapflow's download() returns `false` when the fetch fails, so guard the
    // destructure (an unguarded `{ content }` here threw "undefined is not an object").
    const rawDl = await c.download(String(uid), undefined, { uid: true });
    if (!rawDl?.content) return null;
    const rawChunks: Buffer[] = [];
    for await (const chunk of rawDl.content) {
      rawChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawSource = Buffer.concat(rawChunks);
    const parsed = await simpleParser(rawSource);

    // Parse MIME once so quoted-printable/base64 and non-UTF8 messages are
    // decoded correctly. AI inspection still receives the unsanitized body.
    const bodyText = parsed.text?.trim() ? parsed.text : (parsed.html ? htmlToText(parsed.html) : '');

    const attachments = findAttachments(msg.bodyStructure);

    return {
      message: {
        uid: msg.uid,
        from: formatAddress(msg.envelope?.from),
        to: formatAddress(msg.envelope?.to),
        cc: formatAddress(msg.envelope?.cc),
        replyTo: parsed.replyTo?.value[0]?.address || parsed.from?.value[0]?.address || '',
        messageId: parsed.messageId || '',
        references: typeof parsed.references === 'string' ? [parsed.references] : parsed.references || [],
        subject: msg.envelope?.subject || '',
        date: msg.envelope?.date?.toISOString() || '',
        seen: msg.flags?.has('\\Seen') || false,
        flagged: msg.flags?.has('\\Flagged') || false,
        body_text: bodyText,
        attachments,
        attachment_count: attachments.length,
        rawHeaders,
      },
      uidValidity,
      rawSource,
    };
  } finally {
    lock.release();
  }
}

/** Download only the raw RFC822 source of a message (no parsing). Used to redeem attachment links. */
export async function getRawMessage(folder: string, uid: number, accountId?: string): Promise<Buffer | null> {
  const c = await getClient(accountId);
  const lock = await c.getMailboxLock(folder, { readOnly: true });
  try {
    const dl = await c.download(String(uid), undefined, { uid: true });
    if (!dl?.content) return null;
    const chunks: Buffer[] = [];
    for await (const chunk of dl.content) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  } finally {
    lock.release();
  }
}

export async function searchMessages(
  folder: string,
  query: string,
  field: 'from' | 'to' | 'subject' | 'body' | 'all',
  since: string | undefined,
  before: string | undefined,
  limit: number,
  page: number = 1,
  accountId?: string,
  flagged?: boolean,
  clientForAccount: typeof getClient = getClient,
): Promise<PaginatedResult<EmailSummary>> {
  const c = await clientForAccount(accountId);
  const lock = await c.getMailboxLock(folder, { readOnly: true });
  try {
    const searchQuery: any = {};
    if (field === 'all') searchQuery.text = query;
    else if (field === 'body') searchQuery.body = query;
    else searchQuery[field] = query;
    if (since) searchQuery.since = new Date(since);
    if (before) searchQuery.before = new Date(before);
    if (flagged !== undefined) searchQuery.flagged = flagged;

    return await fetchUidPage(c, (await c.search(searchQuery, { uid: true })) || [], limit, page);
  } finally {
    lock.release();
  }
}

export async function deleteMessages(folder: string, uids: number[], accountId?: string): Promise<number> {
  const c = await getClient(accountId);
  const lock = await c.getMailboxLock(folder);
  try {
    await c.messageDelete(uids, { uid: true });
    return uids.length;
  } finally {
    lock.release();
  }
}

export async function deleteMessagesFromSender(accountId: string, sender: string, domain?: string, signal?: AbortSignal) {
  const account = getAccountById(accountId);
  if (!account) throw new Error('Account no longer exists');
  return deleteSenderWithClient(createClient(account, false), sender, domain, signal);
}

export async function moveMessages(folder: string, uids: number[], destination: string, accountId?: string): Promise<number> {
  const c = await getClient(accountId);
  const lock = await c.getMailboxLock(folder);
  try {
    const moved = await c.messageMove(uids, destination, { uid: true });
    if (!moved) throw new Error('Could not move messages');
    return uids.length;
  } finally {
    lock.release();
  }
}

export async function markMessagesRead(folder: string, uids: number[], seen: boolean, accountId?: string, clientForAccount: typeof getClient = getClient): Promise<number> {
  const c = await clientForAccount(accountId);
  const lock = await c.getMailboxLock(folder);
  try {
    const changed = seen
      ? await c.messageFlagsAdd(uids, ['\\Seen'], { uid: true })
      : await c.messageFlagsRemove(uids, ['\\Seen'], { uid: true });
    if (!changed) throw new Error('Could not update message read state');
    return uids.length;
  } finally {
    lock.release();
  }
}

export async function markMessagesFlagged(folder: string, uids: number[], flagged: boolean, accountId?: string, clientForAccount: typeof getClient = getClient): Promise<number> {
  const c = await clientForAccount(accountId);
  const lock = await c.getMailboxLock(folder);
  try {
    const changed = flagged
      ? await c.messageFlagsAdd(uids, ['\\Flagged'], { uid: true })
      : await c.messageFlagsRemove(uids, ['\\Flagged'], { uid: true });
    if (!changed) throw new Error('Could not update message flagged state');
    return uids.length;
  } finally {
    lock.release();
  }
}

/**
 * APPEND a raw RFC822 message to the account's Drafts folder (special-use `\\Drafts`,
 * else `fallbackFolder`, created when missing) flagged `\\Draft \\Seen`.
 */
export async function appendDraft(
  raw: Buffer,
  accountId: string | undefined,
  fallbackFolder: string,
  clientForAccount: typeof getClient = getClient,
): Promise<{ folder: string; uid: number | null }> {
  const c = await clientForAccount(accountId);
  const boxes = await c.list();
  const special = boxes.find(m => m.specialUse === '\\Drafts' && !m.flags.has('\\Noselect'));
  const folder = special?.path ?? fallbackFolder;
  if (!special && !boxes.some(m => m.path === folder)) await c.mailboxCreate(folder);
  const res = await c.append(folder, raw, ['\\Draft', '\\Seen']);
  if (!res) throw new Error('Could not save draft');
  return { folder: res.destination || folder, uid: res.uid ?? null };
}

/** Sanitize body text for safe delivery to agents. Call after AI filter has inspected the raw text. */
export function sanitizeMessageBody(text: string): string {
  const isHtml = /<html|<body|<div|<p\b/i.test(text);
  const { sanitized } = isHtml ? sanitizeHtml(text) : sanitizeBody(text);
  return sanitized;
}

export async function disconnect(): Promise<void> {
  for (const [id, client] of clients) {
    try { await client.logout(); } catch { }
    clients.delete(id);
  }
}
