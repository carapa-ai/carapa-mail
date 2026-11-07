// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test, describe, mock, beforeEach } from 'bun:test';
import type { IncomingMessage, ServerResponse } from 'http';

// Mocks MUST be set up before importing the module that uses them
mock.module('../db/index.js', () => ({
    getStats: mock(async () => ({ total: 10, passed: 5 })),
    listAccounts: mock(async () => []),
    listQuarantine: mock(async () => []),
    getQuarantineEntry: mock(async (id: string) => ['q1', 'released', 'outbound'].includes(id)
      ? { id, account_id: 'acc1', direction: id === 'outbound' ? 'outbound' : 'inbound', status: id === 'released' ? 'released' : 'pending', raw_eml: Buffer.from('') }
      : null),
    clearScans: mock(async (_opts: unknown) => 1),
    listAuditLog: mock(async () => []),
    listRules: mock(async () => []),
    insertRule: mock(async () => { }),
    deleteRule: mock(async () => { }),
    autoWhitelistSender: mock(async () => { }),
    addToWhitelist: mock(async () => {}),
    logAudit: mock(async () => { }),
}));

mock.module('../accounts.js', () => ({
    getAllAccounts: mock(() => []),
    getAccountById: mock((id: string) => id === 'acc1' ? { id: 'acc1', email: 'test@test.com', imap: {}, smtp: {} } : null),
    getAccountByEmail: mock((email: string) => email === 'test@test.com' ? { id: 'acc1' } : null),
    authenticateAccount: mock((email: string, pass: string) => email === 'test@test.com' && pass === 'good' ? { id: 'acc1', email } : null),
    addAccount: mock(async () => ({ id: 'new-acc', email: 'new@test.com' })),
    updateAccount: mock(async (id: string) => ({ id, email: 'updated@test.com' })),
    removeAccount: mock(async (id: string) => id === 'acc1'),
    testAccount: mock(async () => ({ imap: true, smtp: true })),
    testCredentials: mock(async () => ({ imap: true, smtp: true })),
}));

mock.module('../rate-limiter.js', () => ({
    checkRateLimit: mock(() => ({ allowed: true, retryAfter: 0 })),
    recordAttempt: mock(),
}));

mock.module('../email/quarantine.js', () => ({
    releaseFromQuarantine: mock(async (id: string) => id === 'q1' ? Buffer.from('test') : null),
    deleteFromQuarantine: mock(async (id: string) => id === 'q1'),
    quarantineMessage: mock(async () => { }),
}));

mock.module('../smtp/relay.js', () => ({
    relayRawMessage: mock(async () => { }),
}));

mock.module('../agent/filter.js', () => ({
    inspectEmail: mock(async () => ({ action: 'pass', reason: 'ok' })),
}));

// Import after mocks are set up
import { matchRoute } from './routes.js';
import { clearScans, addToWhitelist } from '../db/index.js';
import { releaseFromQuarantine } from '../email/quarantine.js';
import { relayRawMessage } from '../smtp/relay.js';
import { startBlockSenderJob } from '../email/block-sender.js';
import type { Account } from '../accounts.js';
import { getAllAccounts, getAccountById } from '../accounts.js';

class MockResponse {
    statusCode: number = 200;
    headers: Record<string, string> = {};
    body: string = '';
    writeHead(status: number, headers: Record<string, string>) {
        this.statusCode = status;
        this.headers = headers;
    }
    end(data: string) {
        this.body += data;
    }
    json() {
        try {
            return JSON.parse(this.body);
        } catch {
            return this.body;
        }
    }
}

class MockRequest {
    method: string;
    url: string;
    socket = { remoteAddress: '127.0.0.1' };
    headers = { host: 'localhost' };
    carapamailAuth?: { type: string; accountId?: string };
    _body: string;

    constructor({ method, url, body, auth }: { method: string, url: string, body?: string, auth?: { type: string; accountId?: string } }) {
        this.method = method;
        this.url = url;
        this._body = body || '';
        this.carapamailAuth = auth;
    }

    async *[Symbol.asyncIterator]() {
        yield Buffer.from(this._body);
    }
}

describe('API Routes', () => {
    test('admin whitelist applies to every connected account and user whitelist remains account-scoped', async () => {
        const path = '/whitelist';
        const route = matchRoute('POST', path)!;
        const fixture = [{ id: 'acc1', email: 'one@test.com' }, { id: 'acc2', email: 'two@test.com' }];
        (getAllAccounts as any).mockReturnValue(fixture);
        (getAccountById as any).mockImplementation((id: string) => fixture.find(a => a.id === id));
        try {
            (addToWhitelist as any).mockClear();
            const admin = new MockRequest({ method: 'POST', url: path, auth: { type: 'admin' }, body: JSON.stringify({ type: 'domain', pattern: 'Example.com' }) });
            const adminRes = new MockResponse();
            await route.handler(admin as unknown as IncomingMessage, adminRes as unknown as ServerResponse, route.params);
            expect(adminRes.statusCode).toBe(201);
            expect(adminRes.json().releaseJob.accountIds).toEqual(['acc1', 'acc2']);
            expect(addToWhitelist).toHaveBeenCalledTimes(1);
            expect(addToWhitelist).toHaveBeenCalledWith('default', 'domain', 'example.com', 'manual');
            const userRes = new MockResponse();
            await route.handler(new MockRequest({ method: 'POST', url: path, auth: { type: 'user', accountId: 'acc1' }, body: JSON.stringify({ type: 'email', pattern: 'news@example.com' }) }) as unknown as IncomingMessage, userRes as unknown as ServerResponse, route.params);
            expect(userRes.statusCode).toBe(201);
            expect(userRes.json().releaseJob.accountIds).toEqual(['acc1']);
            const denied = new MockResponse();
            await route.handler(new MockRequest({ method: 'POST', url: path, auth: { type: 'user', accountId: 'acc1' }, body: JSON.stringify({ type: 'email', pattern: 'news@example.com', account_id: 'acc2' }) }) as unknown as IncomingMessage, denied as unknown as ServerResponse, route.params);
            expect(denied.statusCode).toBe(403);
            const deleteGlobal = matchRoute('DELETE', '/whitelist')!;
            const deleteDenied = new MockResponse();
            await deleteGlobal.handler(new MockRequest({ method: 'DELETE', url: '/whitelist', auth: { type: 'user', accountId: 'acc1' }, body: JSON.stringify({ type: 'domain', pattern: 'example.com', account_id: 'default' }) }) as unknown as IncomingMessage, deleteDenied as unknown as ServerResponse, deleteGlobal.params);
            expect(deleteDenied.statusCode).toBe(403);
            const status = matchRoute('GET', '/whitelist/release-jobs/' + adminRes.json().releaseJob.id)!;
            const hidden = new MockResponse();
            await status.handler(new MockRequest({ method: 'GET', url: '', auth: { type: 'user', accountId: 'acc1' } }) as unknown as IncomingMessage, hidden as unknown as ServerResponse, status.params);
            expect(hidden.statusCode).toBe(404);
        } finally {
            (getAllAccounts as any).mockReturnValue([]);
            (getAccountById as any).mockImplementation((id: string) => id === 'acc1' ? { id: 'acc1', email: 'test@test.com', imap: {}, smtp: {} } : null);
        }
    });

    test('cleanup status and retry are admin-only, and retry requires confirmation of the saved target', async () => {
        const { job, completion } = await startBlockSenderJob('routes-retry@example.com', false, {
            accounts: () => [{ id: 'one' }] as Account[],
            saveRule: async () => 'rule', clearScans: async () => 0,
            deleteQuarantine: async () => 1,
            deleteMessages: async () => ({ deleted: 0, failures: [{ folder: 'INBOX', error: 'offline' }] }),
        });
        await completion;
        for (const [method, path] of [['GET', '/quarantine/block-sender-jobs/' + job.id], ['POST', '/quarantine/block-sender-jobs/' + job.id + '/retry']]) {
            const route = matchRoute(method, path)!;
            for (const auth of [{ type: 'user', accountId: 'one' }, { type: 'guest' }]) {
                const req = new MockRequest({ method, url: path, auth, body: JSON.stringify({ confirmed: true, confirmedTarget: job.target }) });
                const res = new MockResponse();
                await route.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route.params);
                expect(res.statusCode).toBe(403);
            }
        }
        const path = '/quarantine/block-sender-jobs/' + job.id + '/retry';
        const route = matchRoute('POST', path)!;
        for (const body of [{}, { confirmed: true, confirmedTarget: 'different@example.com' }]) {
            const req = new MockRequest({ method: 'POST', url: path, auth: { type: 'admin' }, body: JSON.stringify(body) });
            const res = new MockResponse();
            await route.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route.params);
            expect(res.statusCode).toBe(400);
        }
    });

    test('block sender is admin-only and requires explicit confirmation', async () => {
        const route = matchRoute('POST', '/quarantine/q1/block-sender')!;
        for (const auth of [{ type: 'user', accountId: 'acc1' }, { type: 'guest' }, { type: 'admin' }]) {
            const req = new MockRequest({ method: 'POST', url: '/quarantine/q1/block-sender', body: '{}', auth });
            const res = new MockResponse();
            await route.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route.params);
            expect(res.statusCode).toBe(auth.type === 'admin' ? 400 : 403);
        }
    });
    test('Health endpoint', async () => {
        const route = matchRoute('GET', '/health');
        expect(route).not.toBeNull();
        const req = new MockRequest({ method: 'GET', url: '/health' });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ status: 'ok' });
    });

    test('Auth endpoint - success', async () => {
        const route = matchRoute('POST', '/api/auth');
        expect(route).not.toBeNull();
        const req = new MockRequest({
            method: 'POST',
            url: '/api/auth',
            body: JSON.stringify({ email: 'test@test.com', password: 'good' })
        });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ accountId: 'acc1', email: 'test@test.com' });
    });

    test('Auth endpoint - failure', async () => {
        const route = matchRoute('POST', '/api/auth');
        const req = new MockRequest({
            method: 'POST',
            url: '/api/auth',
            body: JSON.stringify({ email: 'test@test.com', password: 'bad' })
        });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(401);
        expect(res.json()).toEqual({ error: 'Invalid email or password' });
    });

    test('Stats endpoint - user access', async () => {
        const route = matchRoute('GET', '/stats');
        const req = new MockRequest({ method: 'GET', url: '/stats', auth: { type: 'user', accountId: 'acc1' } });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ total: 10, passed: 5 });
    });

    test('Stats endpoint - unauthorized without auth', async () => {
        const route = matchRoute('GET', '/stats');
        const req = new MockRequest({ method: 'GET', url: '/stats', auth: { type: 'none' } });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(401);
    });

    test('Create account - missing fields', async () => {
        const route = matchRoute('POST', '/api/accounts');
        const req = new MockRequest({ method: 'POST', url: '/api/accounts', body: '{}' });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(400);
        expect(res.json().error).toContain('Missing required fields');
    });

    test('Create account - success', async () => {
        const route = matchRoute('POST', '/api/accounts');
        const validBody = {
            id: 'new-acc', email: 'new@test.com', imapHost: 'imap.tld', imapUser: 'u', imapPass: 'p', localPassword: 'lp'
        };
        const req = new MockRequest({ method: 'POST', url: '/api/accounts', body: JSON.stringify(validBody) });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(201);
        expect(res.json().id).toBe('new-acc');
    });

    test('Create and update account - webhook URL rejected when not allowed', async () => {
        // WEBHOOK_ALLOWED_HOSTS is unset in tests, so any webhook URL is refused
        const createRoute = matchRoute('POST', '/api/accounts');
        const body = { id: 'new-acc', email: 'new@test.com', imapHost: 'imap.tld', imapUser: 'u', imapPass: 'p', localPassword: 'lp', webhookUrl: 'http://hook.test:3100/events' };
        const createRes = new MockResponse();
        await createRoute!.handler(new MockRequest({ method: 'POST', url: '/api/accounts', body: JSON.stringify(body) }) as unknown as IncomingMessage, createRes as unknown as ServerResponse, createRoute!.params);
        expect(createRes.statusCode).toBe(400);

        const putRoute = matchRoute('PUT', '/api/accounts/acc1');
        const putRes = new MockResponse();
        await putRoute!.handler(new MockRequest({ method: 'PUT', url: '/api/accounts/acc1', body: JSON.stringify({ webhookUrl: 'http://hook.test:3100/events' }), auth: { type: 'admin' } }) as unknown as IncomingMessage, putRes as unknown as ServerResponse, putRoute!.params);
        expect(putRes.statusCode).toBe(400);

        // Clearing is always allowed
        const clearRes = new MockResponse();
        await putRoute!.handler(new MockRequest({ method: 'PUT', url: '/api/accounts/acc1', body: JSON.stringify({ webhookUrl: '' }), auth: { type: 'admin' } }) as unknown as IncomingMessage, clearRes as unknown as ServerResponse, putRoute!.params);
        expect(clearRes.statusCode).toBe(200);
    });

    test('Quarantine endpoints', async () => {
        (clearScans as any).mockClear();
        const route = matchRoute('GET', '/quarantine/q1');
        const req = new MockRequest({ method: 'GET', url: '/quarantine/q1', auth: { type: 'admin' } });
        const res = new MockResponse();
        await route!.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route!.params);
        expect(res.statusCode).toBe(200);
        expect(res.json().id).toBe('q1');

        // Test release
        const releaseRoute = matchRoute('POST', '/quarantine/q1/release');
        const releaseReq = new MockRequest({ method: 'POST', url: '/quarantine/q1/release', auth: { type: 'admin' } });
        const releaseRes = new MockResponse();
        await releaseRoute!.handler(releaseReq as unknown as IncomingMessage, releaseRes as unknown as ServerResponse, releaseRoute!.params);
        expect(releaseRes.statusCode).toBe(200);
        expect(releaseRes.json().released).toBe(true);
        expect(releaseRes.json().scansCleared).toBe(2);
        expect(clearScans).toHaveBeenCalledWith({ accountId: 'acc1', context: 'inbound' });
        expect(clearScans).toHaveBeenCalledWith({ accountId: 'acc1', context: 'inbound-agent' });
        expect(clearScans).toHaveBeenCalledTimes(2);
    });

    test('releasing an already released entry clears stale blocks without another delivery', async () => {
        (clearScans as any).mockClear();
        (releaseFromQuarantine as any).mockClear();
        (relayRawMessage as any).mockClear();
        const route = matchRoute('POST', '/quarantine/released/release')!;
        const req = new MockRequest({ method: 'POST', url: '/quarantine/released/release', auth: { type: 'user', accountId: 'acc1' } });
        const res = new MockResponse();
        await route.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, route.params);
        expect(res.json()).toMatchObject({ released: true, alreadyReleased: true, relayed: false, scansCleared: 2 });
        expect(releaseFromQuarantine).not.toHaveBeenCalled();
        expect(relayRawMessage).not.toHaveBeenCalled();
        expect(clearScans).toHaveBeenCalledTimes(2);
    });

    test('foreign-account releases cannot clear scans and outbound releases do not clear inbound scans', async () => {
        (clearScans as any).mockClear();
        (releaseFromQuarantine as any).mockClear();
        const denied = matchRoute('POST', '/quarantine/released/release')!;
        const req = new MockRequest({ method: 'POST', url: '/quarantine/released/release', auth: { type: 'user', accountId: 'other' } });
        const res = new MockResponse();
        await denied.handler(req as unknown as IncomingMessage, res as unknown as ServerResponse, denied.params);
        expect(res.statusCode).toBe(403);
        expect(clearScans).not.toHaveBeenCalled();
        expect(releaseFromQuarantine).not.toHaveBeenCalled();

        (releaseFromQuarantine as any).mockResolvedValueOnce(Buffer.from('From: sender@example.com\r\nTo: recipient@example.com\r\n\r\nBody'));
        const outbound = matchRoute('POST', '/quarantine/outbound/release')!;
        const own = new MockRequest({ method: 'POST', url: '/quarantine/outbound/release', auth: { type: 'user', accountId: 'acc1' } });
        const outRes = new MockResponse();
        await outbound.handler(own as unknown as IncomingMessage, outRes as unknown as ServerResponse, outbound.params);
        expect(outRes.json().released).toBe(true);
        expect(clearScans).not.toHaveBeenCalled();
    });

    test('Rules endpoint - Admin restricted', async () => {
        const getRoute = matchRoute('GET', '/rules');
        const req1 = new MockRequest({ method: 'GET', url: '/rules', auth: { type: 'user', accountId: 'acc1' } });
        const res1 = new MockResponse();
        await getRoute!.handler(req1 as unknown as IncomingMessage, res1 as unknown as ServerResponse, getRoute!.params);
        expect(res1.statusCode).toBe(403);

        const req2 = new MockRequest({ method: 'GET', url: '/rules', auth: { type: 'admin' } });
        const res2 = new MockResponse();
        await getRoute!.handler(req2 as unknown as IncomingMessage, res2 as unknown as ServerResponse, getRoute!.params);
        expect(res2.statusCode).toBe(200);
    });

    test('Rules endpoint - POST validation', async () => {
        const route = matchRoute('POST', '/rules');
        // valid
        const reqValid = new MockRequest({ method: 'POST', url: '/rules', body: JSON.stringify({ type: 'allow', match_field: 'from', match_pattern: '.*' }), auth: { type: 'admin' } });
        const resValid = new MockResponse();
        await route!.handler(reqValid as unknown as IncomingMessage, resValid as unknown as ServerResponse, route!.params);
        expect(resValid.statusCode).toBe(201);

        // invalid regex
        const reqInvalidReg = new MockRequest({ method: 'POST', url: '/rules', body: JSON.stringify({ type: 'allow', match_field: 'from', match_pattern: '[unclosed' }), auth: { type: 'admin' } });
        const resInvalidReg = new MockResponse();
        await route!.handler(reqInvalidReg as unknown as IncomingMessage, resInvalidReg as unknown as ServerResponse, route!.params);
        expect(resInvalidReg.statusCode).toBe(400);
        expect(resInvalidReg.json().error).toContain('not a valid regular expression');
    });

    test('Delete account endpoint', async () => {
        const route = matchRoute('DELETE', '/api/accounts/acc1');
        const params = route!.params;

        // user deleting their own account (needs valid password)
        const reqGoodBody = new MockRequest({ method: 'DELETE', url: '/api/accounts/acc1', body: JSON.stringify({ password: 'good' }), auth: { type: 'user', accountId: 'acc1' } });
        const resGoodBody = new MockResponse();
        await route!.handler(reqGoodBody as unknown as IncomingMessage, resGoodBody as unknown as ServerResponse, params);
        expect(resGoodBody.statusCode).toBe(200);
        expect(resGoodBody.json()).toEqual({ deleted: true });

        // admin deleting bypasses password
        const reqAdmin = new MockRequest({ method: 'DELETE', url: '/api/accounts/acc1', body: '', auth: { type: 'admin' } });
        const resAdmin = new MockResponse();
        await route!.handler(reqAdmin as unknown as IncomingMessage, resAdmin as unknown as ServerResponse, params);
        expect(resAdmin.statusCode).toBe(200);
        expect(resAdmin.json()).toEqual({ deleted: true });
    });
});
