// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { ImapFlow, CopyResponseObject } from 'imapflow';
import {
  AUTO_QUARANTINE,
  FILTER_CONFIDENCE_THRESHOLD,
  INBOUND_SCAN_INTERVAL,
  INCOMING_FOLDER,
} from './config.js';
import { getScannerState, setScannerState, logAudit, getMatchingRules, insertQuarantine, recordScan, getScan, pruneScans, isWhitelisted } from './db/index.js';
import { deleteBlacklistedMessage } from './email/delete-blacklisted.js';
import { inspectEmail } from './agent/filter.js';
import { findBodyPart, htmlToText } from './email/html-text.js';
import { getAllAccounts, getAccountById, type Account } from './accounts.js';
import { parseHeaders, SECURITY_HEADERS } from './email/parser.js';
import type { FilterDecision, EmailSummary } from './types.js';
import { randomUUID } from 'crypto';
import { logger } from './logger.js';
import { notifyWebhook, type WebhookMessage } from './webhook.js';

/** Collaborators with side effects (DB, AI filter, webhook); replaced in tests. */
export const scannerDeps = {
  getScannerState, setScannerState, logAudit, getMatchingRules, insertQuarantine, recordScan, getScan,
  pruneScans, isWhitelisted, inspectEmail, notifyWebhook,
};

const FOLDER = 'INBOX';
const SPAM_FOLDER = 'Junk';

function formatAddress(addrs?: { name?: string; address?: string }[]): string {
  if (!addrs?.length) return '';
  return addrs.map(a => a.name ? `${a.name} <${a.address}>` : a.address || '').join(', ');
}

function findAttachments(structure: any): { filename: string; contentType: string; size: number }[] {
  const result: { filename: string; contentType: string; size: number }[] = [];
  if (!structure) return result;
  if (structure.disposition === 'attachment' || structure.dispositionParameters?.filename) {
    result.push({
      filename: structure.dispositionParameters?.filename || structure.parameters?.name || 'unknown',
      contentType: structure.type || 'application/octet-stream',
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

/**
 * Per-account scanner loop state
 */
interface ScannerLoop {
  account: Account;
  client: ImapFlow | null;
  pollTimer: ReturnType<typeof setTimeout> | null;
  stopped: boolean;
  knownFolders: Set<string>;
}

function createClient(account: Account): ImapFlow {
  const client = new ImapFlow({
    host: account.imap.host,
    port: account.imap.port,
    secure: true,
    auth: { user: account.imap.user, pass: account.imap.pass },
    logger: false,
  });
  client.on('error', (err: Error) => {
    logger.error('scanner', `[${account.id}] IMAP error: ${err.message}`);
  });
  return client;
}

async function ensureFolder(c: ImapFlow, folder: string, knownFolders: Set<string>): Promise<void> {
  if (knownFolders.has(folder)) return;
  try {
    await c.mailboxCreate(folder);
  } catch (e: any) {
    if (!e.message?.includes('ALREADYEXISTS') && !e.responseStatus) {
      logger.warn('scanner', `Could not create folder "${folder}": ${e.message}`);
    }
  }
  try {
    await c.mailboxSubscribe(folder);
  } catch {
    // Not critical
  }
  knownFolders.add(folder);
}

/** Message metadata kept until a passed message reaches its final folder, then sent as webhook. */
type WebhookMeta = Omit<WebhookMessage, 'folder' | 'uid' | 'uidValidity'> & {
  inboxUidValidity: number;
};

function isoDate(d: Date | undefined): string | null {
  const date = d ? new Date(d) : null;
  return date && !isNaN(date.getTime()) ? date.toISOString() : null;
}

/** Send the webhook for a passed message; uses the live account settings (they may have been edited). */
function fireWebhook(loop: ScannerLoop, meta: WebhookMeta, folder: string, uid: number | null, uidValidity: number | null): void {
  const account = getAccountById(loop.account.id) ?? loop.account;
  if (!account.webhookUrl) return;
  scannerDeps.notifyWebhook(account, { ...meta, folder, uid, uidValidity });
}

/**
 * Scan a message in INBOX. Returns the webhook metadata if the message passed and
 * stays in INBOX (needs a UID refresh bounce), or null otherwise.
 */
async function processMessage(loop: ScannerLoop, uid: number, uidValidity: number): Promise<WebhookMeta | null> {
  const { client: c, account } = loop;
  if (!c) return null;

  // Skip if already scanned (e.g. bounced back from Incoming with a new UID)
  const existing = await scannerDeps.getScan(FOLDER, uid, uidValidity, 'inbound', account.id);
  if (existing?.action === 'pass') return null;

  const msg = await c.fetchOne(String(uid), {
    envelope: true,
    flags: true,
    bodyStructure: true,
    uid: true,
    headers: SECURITY_HEADERS,
  }, { uid: true });

  if (!msg) return null;

  const from = formatAddress(msg.envelope?.from);
  const to = formatAddress(msg.envelope?.to);
  const subject = msg.envelope?.subject || '(no subject)';

  let bodyText = '';
  const bodyPart = findBodyPart(msg.bodyStructure);
  if (bodyPart) {
    try {
      const { content } = await c.download(String(uid), bodyPart.part, { uid: true });
      const chunks: Buffer[] = [];
      for await (const chunk of content) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      bodyText = Buffer.concat(chunks).toString('utf-8');
      if (bodyPart.isHtml) bodyText = htmlToText(bodyText);
    } catch {
      // If body download fails, filter with headers only
    }
  }

  const emailSummary: EmailSummary = {
    direction: 'inbound',
    from,
    to,
    subject,
    body: bodyText.slice(0, 2000),
    attachments: findAttachments(msg.bodyStructure),
    headers: msg.headers ? parseHeaders(msg.headers) : {},
  };

  const rule = await scannerDeps.getMatchingRules({
    from: emailSummary.from,
    to: emailSummary.to,
    subject: emailSummary.subject,
    body: emailSummary.body,
  }, 'inbound');

  // A proxy read may already have cached a rejection before the scanner sees
  // the arrival. Sender blocks still need their permanent-deletion action.
  if (existing && !(rule?.type === 'block' && rule.match_field === 'from')) return null;

  let decision: FilterDecision;
  const startTime = Date.now();

  const isSenderWhitelisted = await scannerDeps.isWhitelisted(account.id, from);

  if (rule) {
    // Explicit rules always take precedence over auto-whitelisting
    decision = {
      action: rule.type === 'allow' ? 'pass' : rule.type === 'block' ? 'reject' : rule.type,
      reason: `Matched rule: ${rule.match_field} ~ ${rule.match_pattern}`,
      confidence: 1,
      categories: [],
    };
  } else if (isSenderWhitelisted) {
    decision = {
      action: 'pass',
      reason: `Sender ${from} is whitelisted (previous outbound contact or manual whitelist)`,
      confidence: 1,
      categories: ['whitelisted'],
    };
  } else if (!AUTO_QUARANTINE) {
    decision = { action: 'pass', reason: 'Log-only mode', confidence: 1, categories: [] };
  } else {
    decision = await scannerDeps.inspectEmail(emailSummary, undefined, account.id);
    if (decision.action === 'reject' && decision.confidence < FILTER_CONFIDENCE_THRESHOLD) {
      decision.action = 'quarantine';
      decision.reason += ' (low confidence, quarantined for review)';
    }
  }

  const latencyMs = Date.now() - startTime;

  await scannerDeps.logAudit({
    direction: 'inbound',
    from_addr: from,
    to_addr: to,
    subject,
    decision,
    latency_ms: latencyMs,
    accountId: account.id,
  });

  const moveTarget = decision.move_to || undefined;

  logger.info('scanner',
    `[${account.id}] ${decision.action.toUpperCase()} uid=${uid} from=${from} subject="${subject}"${moveTarget ? ` → ${moveTarget}` : ''} (${latencyMs}ms)`,
  );

  if (decision.action === 'reject' || decision.action === 'quarantine') {
    try {
      if (await deleteBlacklistedMessage(c, rule, uid)) {
        logger.info('scanner', `[${account.id}] Permanently deleted blacklisted sender message uid=${uid}`);
        return null;
      }
    } catch (error) {
      logger.error('scanner', `[${account.id}] Blacklist deletion failed for uid=${uid}; retaining block and moving to Spam: ${String(error)}`);
    }
    const target = moveTarget || SPAM_FOLDER;
    try {
      await ensureFolder(c, target, loop.knownFolders);
      await c.messageMove(String(uid), target, { uid: true });
    } catch (e: any) {
      logger.error('scanner', `[${account.id}] Failed to move uid=${uid} to ${target}: ${e.message}`);
    }
    // Fail with the error (quarantine/reject) as before, but on a TRANSIENT AI failure
    // skip the scan cache so getScan() won't short-circuit a later re-scan of this message.
    if (!decision.unavailable) {
      await scannerDeps.recordScan(FOLDER, uid, uidValidity, decision.action, decision.reason, 'inbound', account.id);
    } else {
      logger.warn('scanner', `[${account.id}] AI filter unavailable for uid=${uid} — applied ${decision.action} but not caching (re-scannable)`);
    }

    if (decision.action === 'quarantine') {
      await scannerDeps.insertQuarantine({
        id: randomUUID(),
        direction: 'inbound',
        from_addr: from,
        to_addr: to,
        subject,
        body_preview: bodyText.slice(0, 500),
        raw_eml: Buffer.from(''),
        reason: decision.reason,
        categories: decision.categories,
        confidence: decision.confidence,
        accountId: account.id,
      });
    }
    return null;
  }

  const meta: WebhookMeta = {
    accountId: account.id,
    accountEmail: account.email,
    messageId: msg.envelope?.messageId || null,
    from,
    subject,
    date: isoDate(msg.envelope?.date),
    categories: decision.categories,
    inboxUidValidity: uidValidity,
  };

  if (decision.action === 'pass' && moveTarget) {
    let moved: CopyResponseObject | false = false;
    try {
      await ensureFolder(c, moveTarget, loop.knownFolders);
      moved = await c.messageMove(String(uid), moveTarget, { uid: true }) as CopyResponseObject | false;
    } catch (e: any) {
      logger.error('scanner', `[${account.id}] Failed to move uid=${uid} to ${moveTarget}: ${e.message}`);
    }
    await scannerDeps.recordScan(FOLDER, uid, uidValidity, decision.action, decision.reason, 'inbound', account.id);
    // Only a message that reached its target folder is announced
    if (moved) {
      fireWebhook(loop, meta, moveTarget, moved.uidMap?.get(uid) ?? null, moved.uidValidity ? Number(moved.uidValidity) : null);
    }
    return null;
  }

  // Message passes and stays in INBOX — needs a UID bounce so clients refetch the body
  await scannerDeps.recordScan(FOLDER, uid, uidValidity, decision.action, decision.reason, 'inbound', account.id);
  return meta;
}

/** Exported for tests. */
export async function scanNewMessages(loop: ScannerLoop): Promise<void> {
  const { client, account } = loop;
  if (!client?.usable) return;

  // Collect UIDs that need a bounce (passed, staying in INBOX), with their webhook metadata
  const bouncePending: number[] = [];
  const hooks = new Map<number, { meta: WebhookMeta; incomingUid?: number }>();

  const lock = await client.getMailboxLock(FOLDER);
  try {
    const mailbox = client.mailbox;
    if (!mailbox) return;

    const uidValidity = Number(mailbox.uidValidity);
    const state = await scannerDeps.getScannerState(FOLDER, account.id);

    let startUid: number;
    if (!state || state.uid_validity !== uidValidity) {
      if (mailbox.exists === 0) {
        await scannerDeps.setScannerState(FOLDER, uidValidity, 0, account.id);
        return;
      }
      const searchResult = await client.search({ all: true }, { uid: true });
      const uids = Array.isArray(searchResult) ? searchResult : [];
      const lastUid = uids.length > 0 ? uids[uids.length - 1] : 0;
      await scannerDeps.setScannerState(FOLDER, uidValidity, lastUid, account.id);
      logger.info('scanner', `[${account.id}] Initialized baseline: uidValidity=${uidValidity} lastUid=${lastUid}`);
      return;
    }

    startUid = state.last_uid;

    const searchResult = await client.search({ uid: `${startUid + 1}:*` }, { uid: true });
    const uids = Array.isArray(searchResult) ? searchResult : [];
    const newUids = uids.filter((u: number) => u > startUid);

    if (newUids.length === 0) return;

    logger.info('scanner', `[${account.id}] Found ${newUids.length} new message(s) to scan`);

    let lastProcessed = startUid;
    for (const uid of newUids) {
      if (loop.stopped) break;
      try {
        const result = await processMessage(loop, uid, uidValidity);
        if (result) {
          bouncePending.push(uid);
          hooks.set(uid, { meta: result });
        }
        lastProcessed = uid;
      } catch (e: any) {
        logger.error('scanner', `[${account.id}] Error processing uid=${uid}: ${e.message}`);
        lastProcessed = uid;
      }
    }

    if (lastProcessed > startUid) {
      await scannerDeps.setScannerState(FOLDER, uidValidity, lastProcessed, account.id);
      // Prune old scan records for UIDs below the previous baseline
      await scannerDeps.pruneScans(FOLDER, startUid, uidValidity, 'inbound', account.id);
    }

    // Bounce: move passed messages to Incoming (still under INBOX lock)
    if (bouncePending.length > 0) {
      for (const uid of bouncePending) {
        const hook = hooks.get(uid)!;
        let out: CopyResponseObject | false = false;
        try {
          // imapflow resolves false (does not throw) when the server refuses the MOVE
          out = await client.messageMove(String(uid), INCOMING_FOLDER, { uid: true }) as CopyResponseObject | false;
        } catch (e: any) {
          logger.error('scanner', `[${account.id}] Bounce-out failed uid=${uid}: ${e.message}`);
        }
        if (out) {
          hook.incomingUid = out.uidMap?.get(uid);
        } else {
          // The message never left INBOX: it is final there under its original UID
          hooks.delete(uid);
          fireWebhook(loop, hook.meta, FOLDER, uid, uidValidity);
        }
      }
    }
  } finally {
    lock.release();
  }

  // Bounce back: move everything from Incoming → INBOX to get fresh UIDs
  if (bouncePending.length > 0) {
    const hookByIncomingUid = new Map<number, WebhookMeta>();
    for (const h of hooks.values()) if (h.incomingUid) hookByIncomingUid.set(h.incomingUid, h.meta);
    // Moved out without a UID mapping: can only be announced (uid null) once the bounce-back is complete
    const unmapped = [...hooks.values()].filter(h => !h.incomingUid).map(h => h.meta);
    // Moved back successfully but the new INBOX UID is not known from the MOVE reply
    const unresolved: WebhookMeta[] = [];
    let bounceBackFailed = false;
    let movedBack = 0;
    let incomingLock;
    try {
      incomingLock = await client.getMailboxLock(INCOMING_FOLDER);
    } catch {
      return;
    }
    try {
      const searchResult = await client.search({ all: true }, { uid: true });
      const incomingUids = Array.isArray(searchResult) ? searchResult : [];
      for (const uid of incomingUids) {
        try {
          const moveResult = await client.messageMove(String(uid), FOLDER, { uid: true }) as CopyResponseObject | false;
          if (!moveResult) {
            // imapflow resolves false when the server refuses the MOVE: the message is still in Incoming
            bounceBackFailed = true;
            logger.error('scanner', `[${account.id}] Bounce-back refused for uid=${uid}`);
            continue;
          }
          movedBack++;

          // Record scan with the new INBOX UID so the interceptor and scanner skip it
          if (moveResult.uidMap) {
            const newUid = moveResult.uidMap.get(uid);
            const destUv = moveResult.uidValidity ? Number(moveResult.uidValidity) : 0;
            if (newUid && destUv) {
              await scannerDeps.recordScan(FOLDER, newUid, destUv, 'pass', 'UID refresh after scan', 'inbound', account.id);
            }
          }

          // uid chain: original → Incoming (hookByIncomingUid) → INBOX (newUid)
          const meta = hookByIncomingUid.get(uid);
          if (meta) {
            const newUid = moveResult.uidMap?.get(uid);
            if (newUid) {
              const destUv = moveResult.uidValidity ? Number(moveResult.uidValidity) : meta.inboxUidValidity;
              fireWebhook(loop, meta, FOLDER, newUid, destUv);
            } else {
              unresolved.push(meta);
            }
          }
        } catch (e: any) {
          bounceBackFailed = true;
          logger.error('scanner', `[${account.id}] Bounce-back failed uid=${uid}: ${e.message}`);
        }
      }

      // Moved out without a UID mapping the individual messages cannot be matched: treat them as
      // moved back only when every message in Incoming was moved back and there were at least as many
      // as we moved out. Otherwise nothing is sent now.
      if (!bounceBackFailed && movedBack >= unmapped.length) unresolved.push(...unmapped);

      if (incomingUids.length > 0) {
        logger.info('scanner', `[${account.id}] Bounced ${incomingUids.length} message(s) back to INBOX with fresh UIDs`);
      }
    } finally {
      incomingLock.release();
    }

    if (unresolved.length > 0) await announceUnresolved(loop, unresolved);
  }
}

/**
 * Announce messages that were bounced back to INBOX without a reported new UID. With a Message-ID,
 * ask the server (SEARCH HEADER) for it: exactly one hit is the message, so record it as scanned and
 * send its UID. Otherwise send the event with uid null; the scanner may then see the message again
 * and announce it a second time (receivers dedupe by message_id).
 */
async function announceUnresolved(loop: ScannerLoop, metas: WebhookMeta[]): Promise<void> {
  const { client, account } = loop;
  const found = new Map<WebhookMeta, { uid: number; uidValidity: number }>();
  let lock;
  try {
    lock = await client!.getMailboxLock(FOLDER);
    const uidValidity = Number(client!.mailbox ? client!.mailbox.uidValidity : 0);
    for (const meta of metas) {
      if (!meta.messageId) continue;
      const hits = await client!.search({ header: { 'message-id': meta.messageId } }, { uid: true });
      if (Array.isArray(hits) && hits.length === 1 && uidValidity) {
        await scannerDeps.recordScan(FOLDER, hits[0], uidValidity, 'pass', 'UID refresh after scan', 'inbound', account.id);
        found.set(meta, { uid: hits[0], uidValidity });
      }
    }
  } catch (e: any) {
    logger.warn('scanner', `[${account.id}] Could not look up bounced message(s) in INBOX: ${e.message}`);
  } finally {
    lock?.release();
  }
  for (const meta of metas) {
    const hit = found.get(meta);
    fireWebhook(loop, meta, FOLDER, hit?.uid ?? null, hit?.uidValidity ?? meta.inboxUidValidity);
  }
}

async function runLoop(loop: ScannerLoop): Promise<void> {
  while (!loop.stopped) {
    try {
      if (!loop.client?.usable) {
        loop.client = createClient(loop.account);
        await loop.client.connect();
        logger.info('scanner', `[${loop.account.id}] Connected to IMAP`);
        await ensureFolder(loop.client, INCOMING_FOLDER, loop.knownFolders);
      }

      await scanNewMessages(loop);

      try {
        const lock = await loop.client.getMailboxLock(FOLDER);
        try {
          await Promise.race([
            loop.client.idle(),
            new Promise(resolve => {
              loop.pollTimer = setTimeout(resolve, INBOUND_SCAN_INTERVAL);
            }),
          ]);
        } finally {
          lock.release();
        }
      } catch {
        // IDLE interrupted or failed
      }
    } catch (e: any) {
      logger.error('scanner', `[${loop.account.id}] Error: ${e.message}`);
      if (loop.client) {
        try { loop.client.close(); } catch { }
        loop.client = null;
      }
      if (!loop.stopped) {
        await new Promise(resolve => {
          loop.pollTimer = setTimeout(resolve, INBOUND_SCAN_INTERVAL);
        });
      }
    }
  }
}

export async function startInboundScanner(): Promise<{ stop: () => void }> {
  const accounts = getAllAccounts().filter(a => a.imap.host && a.imap.user);

  if (accounts.length === 0) {
    logger.info('scanner', 'Skipped: no accounts with IMAP configured');
    return { stop: () => { } };
  }

  const loops: ScannerLoop[] = [];

  for (const account of accounts) {
    const loop: ScannerLoop = {
      account,
      client: null,
      pollTimer: null,
      stopped: false,
      knownFolders: new Set(),
    };
    loops.push(loop);

    logger.info('scanner', `[${account.id}] Starting inbound scanner (interval=${INBOUND_SCAN_INTERVAL}ms)`);
    runLoop(loop).catch(e => logger.error('scanner', `[${account.id}] Fatal:`, e));
  }

  return {
    stop: () => {
      for (const loop of loops) {
        loop.stopped = true;
        if (loop.pollTimer) clearTimeout(loop.pollTimer);
        if (loop.client) {
          try { loop.client.close(); } catch { }
          loop.client = null;
        }
      }
      logger.info('scanner', 'All scanner loops stopped');
    },
  };
}
