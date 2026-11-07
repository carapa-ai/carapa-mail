// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test, describe, beforeEach, afterAll } from 'bun:test';
import { scanNewMessages, scannerDeps } from './inbound-scanner.js';
import type { FilterDecision } from './types.js';

const realDeps = { ...scannerDeps };
afterAll(() => Object.assign(scannerDeps, realDeps));

const UV = 7;

/** Minimal in-memory IMAP server: folders of messages, MOVE with optional COPYUID mapping and failures. */
class FakeImap {
  usable = true;
  mailbox: { uidValidity: bigint; exists: number } | undefined;
  folders = new Map<string, Map<number, any>>();
  nextUid = new Map<string, number>();
  current = 'INBOX';
  withUidMap = true;
  failMoves = new Set<string>(); // "From>To"
  afterMove?: (move: string) => void; // simulates mail arriving while the scanner works
  noKeywords = false; // server refuses custom keywords
  noMapMoves = new Set<string>(); // "From>To": succeeds but reports no COPYUID mapping

  folder(name: string) {
    if (!this.folders.has(name)) this.folders.set(name, new Map());
    return this.folders.get(name)!;
  }
  add(name: string, envelope: any): number {
    const uid = this.nextUid.get(name) ?? 1;
    this.nextUid.set(name, uid + 1);
    this.folder(name).set(uid, { envelope, flags: new Set<string>() });
    return uid;
  }
  uids(name: string) { return [...this.folder(name).keys()]; }

  async getMailboxLock(name: string) {
    this.current = name;
    this.mailbox = { uidValidity: BigInt(UV), exists: this.folder(name).size };
    return { release() { } };
  }
  async search(query: any) {
    const all = this.uids(this.current).sort((a, b) => a - b);
    if (query.keyword) return all.filter(u => this.folder(this.current).get(u).flags.has(query.keyword));
    return query.uid ? all.filter(u => u >= parseInt(query.uid, 10)) : all;
  }
  async fetchOne(uid: string) {
    const m = this.folder(this.current).get(Number(uid));
    return m && { uid: Number(uid), envelope: m.envelope, flags: new Set(m.flags) };
  }
  async messageFlagsAdd(uid: string, flags: string[]) {
    if (this.noKeywords) return false;
    flags.forEach(f => this.folder(this.current).get(Number(uid)).flags.add(f));
    return true;
  }
  async messageFlagsRemove(uid: string, flags: string[]) {
    flags.forEach(f => this.folder(this.current).get(Number(uid))?.flags.delete(f));
    return true;
  }
  async mailboxCreate() { }
  async mailboxSubscribe() { }
  async messageMove(uid: string, dest: string) {
    const move = `${this.current}>${dest}`;
    if (this.failMoves.has(move)) return false;
    const src = this.folder(this.current);
    const moved = src.get(Number(uid));
    src.delete(Number(uid));
    const newUid = this.add(dest, moved.envelope);
    this.folder(dest).get(newUid).flags = moved.flags; // flags travel with the message
    this.afterMove?.(move);
    return {
      path: this.current, destination: dest, uidValidity: BigInt(UV),
      uidMap: this.withUidMap && !this.noMapMoves.has(move) ? new Map([[Number(uid), newUid]]) : undefined,
    };
  }
}

const envelope = {
  messageId: '<m1@example.com>', subject: 'Hello', date: new Date('2026-01-01T10:00:00Z'),
  from: [{ name: 'Alice', address: 'alice@example.com' }], to: [{ address: 'me@example.com' }],
};

let imap: FakeImap;
let decision: FilterDecision;
let events: any[];
let state: { uid_validity: number; last_uid: number };
let scans: Map<string, string>;

function makeLoop(webhookUrl = 'http://hook.test/events') {
  return {
    account: { id: 'acc1', email: 'me@example.com', webhookUrl, webhookToken: '' } as any,
    client: imap as any,
    pollTimer: null,
    stopped: false,
    knownFolders: new Set<string>(),
    rearrivals: new Set<string>(),
    rearrivalsNext: new Set<string>(),
  };
}

beforeEach(() => {
  imap = new FakeImap();
  decision = { action: 'pass', reason: 'ok', confidence: 1, categories: ['news'] };
  events = [];
  state = { uid_validity: UV, last_uid: 0 };
  scans = new Map();
  Object.assign(scannerDeps, {
    getScannerState: async () => state,
    setScannerState: async (_f: string, uv: number, last: number) => { state = { uid_validity: uv, last_uid: last }; },
    getMatchingRules: async () => null,
    isWhitelisted: async () => false,
    inspectEmail: async () => ({ ...decision }),
    logAudit: async () => { },
    insertQuarantine: async () => { },
    getScan: async (f: string, uid: number, uv: number) => {
      const action = scans.get(`${f}/${uid}/${uv}`);
      return action ? { action, reason: null } : null;
    },
    recordScan: async (f: string, uid: number, uv: number, action: string) => { scans.set(`${f}/${uid}/${uv}`, action); },
    pruneScans: async () => 0,
    notifyWebhook: (_account: unknown, message: unknown) => { events.push(message); },
  });
});

describe('scanner webhook events', () => {
  test('passed message staying in INBOX: one event with the new INBOX UID after the bounce', async () => {
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop());
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      accountId: 'acc1', accountEmail: 'me@example.com', messageId: '<m1@example.com>', folder: 'INBOX',
      uid: 2, uidValidity: UV, from: 'Alice <alice@example.com>', subject: 'Hello',
      date: '2026-01-01T10:00:00.000Z', categories: ['news'],
    });
    expect(imap.uids('INBOX')).toEqual([2]);
    expect(state.last_uid).toBe(1);
  });

  test('pass with move_to: one event with the target folder and its UID', async () => {
    decision.move_to = 'Work';
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop());
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ folder: 'Work', uid: 1, uidValidity: UV });
  });

  test('reject sends nothing', async () => {
    decision = { action: 'reject', reason: 'spam', confidence: 1, categories: ['spam'] };
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop());
    expect(events).toHaveLength(0);
    expect(imap.uids('Junk')).toEqual([1]);
  });

  test('account without a webhook URL sends nothing', async () => {
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop(''));
    expect(events).toHaveLength(0);
  });

  test('no UID mapping: uid is null and the message is announced once across two polls', async () => {
    imap.withUidMap = false;
    imap.add('INBOX', envelope);
    const loop = makeLoop();
    await scanNewMessages(loop);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ folder: 'INBOX', uid: null, uidValidity: UV });

    // The refreshed INBOX UID was never recorded, so the next poll scans (and bounces) it again
    expect(imap.uids('INBOX')).toEqual([2]);
    await scanNewMessages(loop);
    expect(imap.uids('INBOX')).toEqual([3]);
    expect(events).toHaveLength(1);
  });

  test('no UID mapping, more messages than any cache could hold: each announced exactly once across polls', async () => {
    imap.withUidMap = false;
    const N = 1001;
    for (let i = 0; i < N; i++) imap.add('INBOX', { ...envelope, messageId: `<m${i}@example.com>` });
    const loop = makeLoop();
    for (let poll = 0; poll < 3; poll++) await scanNewMessages(loop);
    expect(events).toHaveLength(N);
    expect(new Set(events.map(e => e.messageId)).size).toBe(N);
  });

  test('separate arrivals with identical envelopes and no Message-ID are each announced (UID mapping)', async () => {
    const bare = { subject: 'Hello', from: envelope.from, to: envelope.to };
    imap.add('INBOX', bare);
    imap.add('INBOX', bare);
    await scanNewMessages(makeLoop());
    expect(events).toHaveLength(2);
    expect(events.map(e => e.uid).sort()).toEqual([3, 4]);
  });

  test('identical envelopes without Message-ID and without UID mapping: one event per message, none on re-scan', async () => {
    imap.withUidMap = false;
    const bare = { subject: 'Hello', from: envelope.from, to: envelope.to };
    imap.add('INBOX', bare);
    imap.add('INBOX', bare);
    const loop = makeLoop();
    await scanNewMessages(loop);
    await scanNewMessages(loop);
    expect(events).toHaveLength(2);
  });

  test('a bounced message that is deleted before the next poll does not hide an identical later arrival', async () => {
    imap.withUidMap = false;
    imap.add('INBOX', envelope);
    const loop = makeLoop();
    await scanNewMessages(loop);
    imap.folder('INBOX').clear(); // user deleted it before the next poll
    imap.add('INBOX', envelope); // same Message-ID delivered again
    await scanNewMessages(loop);
    expect(events).toHaveLength(2);
  });

  test('identical arrival during an unmapped bounce, bounced original deleted before tracking: both announced', async () => {
    imap.withUidMap = false;
    imap.add('INBOX', envelope);
    // a distinct arrival with the same envelope lands (uid 2) while the original is out (it returns as uid 3)
    imap.afterMove = move => {
      if (move === 'INBOX>Incoming') imap.add('INBOX', envelope);
      if (move === 'Incoming>INBOX') imap.folder('INBOX').delete(3); // user deletes the original at once
    };
    const loop = makeLoop();
    await scanNewMessages(loop);
    expect(events).toHaveLength(1);
    expect(imap.uids('INBOX')).toEqual([2]);
    imap.afterMove = undefined;
    await scanNewMessages(loop);
    expect(events).toHaveLength(2);
  });

  test('identical arrival during an unmapped bounce, nothing deleted: exactly one event each', async () => {
    imap.withUidMap = false;
    imap.add('INBOX', envelope);
    imap.afterMove = move => { if (move === 'INBOX>Incoming') imap.add('INBOX', envelope); };
    const loop = makeLoop();
    await scanNewMessages(loop);
    expect(imap.uids('INBOX')).toEqual([2, 3]);
    imap.afterMove = undefined;
    await scanNewMessages(loop);
    expect(events).toHaveLength(2);
    // the arrival (uid 2) is announced by the second poll, the returned original (uid 3) is not repeated
    await scanNewMessages(loop);
    await scanNewMessages(loop);
    expect(events).toHaveLength(2);
  });

  test('bounce keywords are removed again, and accounts without webhook are not touched', async () => {
    imap.withUidMap = false;
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop());
    for (const m of imap.folder('INBOX').values()) expect([...m.flags]).toEqual([]);

    const noHook = new FakeImap();
    imap = noHook;
    noHook.add('INBOX', envelope);
    let flagged = false;
    noHook.messageFlagsAdd = async () => { flagged = true; return true; };
    await scanNewMessages(makeLoop(''));
    expect(flagged).toBe(false);
  });

  test('server refusing keywords: still one event per message in the first poll', async () => {
    imap.withUidMap = false;
    imap.noKeywords = true;
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop());
    expect(events).toHaveLength(1);
  });

  test('outbound move without UID mapping but recorded bounce-back: an identical later arrival is announced', async () => {
    imap.noMapMoves.add('INBOX>Incoming'); // bounce-back still maps and records the new INBOX UID
    imap.add('INBOX', envelope);
    const loop = makeLoop();
    await scanNewMessages(loop);
    expect(events).toHaveLength(1);
    expect(events[0].uid).toBeNull();
    expect(scans.get(`INBOX/2/${UV}`)).toBe('pass');
    imap.add('INBOX', envelope); // same Message-ID, a distinct arrival
    await scanNewMessages(loop);
    expect(events).toHaveLength(2);
  });

  test('a distinct identical arrival next to a bounced message is announced once, the bounced one is not repeated', async () => {
    imap.withUidMap = false;
    imap.add('INBOX', envelope);
    const loop = makeLoop();
    await scanNewMessages(loop);
    imap.add('INBOX', envelope); // distinct arrival (uid 3) next to the bounced one (uid 2)
    await scanNewMessages(loop);
    expect(events).toHaveLength(2);
  });

  test.each([true, false])('bounce-back refused by the server (uid map: %p): no event, message still in Incoming', async withMap => {
    imap.withUidMap = withMap;
    imap.failMoves.add('Incoming>INBOX');
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop());
    expect(events).toHaveLength(0);
    expect(imap.uids('Incoming')).toEqual([1]);
    expect(imap.uids('INBOX')).toEqual([]);
  });

  test('bounce-out refused by the server: announced once under its original INBOX UID', async () => {
    imap.failMoves.add('INBOX>Incoming');
    imap.add('INBOX', envelope);
    await scanNewMessages(makeLoop());
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ folder: 'INBOX', uid: 1, uidValidity: UV });
    expect(imap.uids('INBOX')).toEqual([1]);
  });
});
