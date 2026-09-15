// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, mock, test } from 'bun:test';
import { readFileSync } from 'node:fs';

test('admin confirmation previews domain scope, cancels without mutation, and prevents duplicate submissions', async () => {
  const elements = new Map<string, any>();
  const element = (id: string) => {
    if (!elements.has(id)) elements.set(id, {
      addEventListener() {}, focus() {}, style: {}, classList: { add() {}, remove() {} },
      checked: false, disabled: false, textContent: '',
    });
    return elements.get(id);
  };
  // Execute the actual UI script with a minimal DOM and no network or timers.
  const makeUi = new Function('window', 'document', 'sessionStorage', 'fetch',
    readFileSync(new URL('./setup.js', import.meta.url), 'utf8') + `
    return { blockSender, confirmBlockSender, hideBlockSender, updateBlockSenderConfirmation,
      configure(api, notify, reload, watch) { apiJson = api; showMsg = notify; loadQuarantine = reload; watchBlockSenderJob = watch; },
      setUser(value) { isUser = value; }
    };`);
  const ui = makeUi(
    { location: { origin: 'https://mail.test', hostname: 'mail.test' } },
    { getElementById: element, querySelectorAll: () => [] },
    { getItem: () => null },
    () => new Promise(() => {}),
  );
  let finish!: (value: unknown) => void;
  const request = mock(async (_path: string, opts?: { method: string }) => opts?.method === 'POST'
    ? new Promise(resolve => { finish = resolve; })
    : { sender: 'news@bounce.example.co.uk', domain: 'example.co.uk' });
  const reload = mock(() => {});
  const watch = mock(() => {});
  ui.configure(request, mock(() => {}), reload, watch);
  const button = {
    disabled: false, focus() {}, dataset: { entryId: 'entry-1' },
    closest: () => ({ querySelectorAll: () => [button] }),
  };
  ui.setUser(true);
  await ui.blockSender(button);
  expect(request).not.toHaveBeenCalled();
  ui.setUser(false);
  await ui.blockSender(button);
  expect(element('block-sender-domain').checked).toBe(false);
  element('block-sender-domain').checked = true;
  ui.updateBlockSenderConfirmation();
  expect(element('block-sender-warning').textContent).toContain('example.co.uk and all its subdomains');
  expect(element('block-sender-warning').textContent).toContain('ALL accounts');
  ui.hideBlockSender();
  await ui.confirmBlockSender();
  expect(request).toHaveBeenCalledTimes(1); // preview only
  await ui.blockSender(button);
  element('block-sender-domain').checked = true;
  const pending = ui.confirmBlockSender();
  expect(button.disabled).toBe(true);
  await ui.confirmBlockSender();
  expect(request).toHaveBeenCalledTimes(3); // two previews, one mutation
  expect(request).toHaveBeenLastCalledWith('/quarantine/entry-1/block-sender', {
    method: 'POST', signal: expect.any(AbortSignal), body: JSON.stringify({ confirmed: true, blockDomain: true, confirmedTarget: 'example.co.uk' }),
  });
  const job = { id: 'job-1', status: 'running', result: { quarantineDeleted: 2 } };
  finish(job);
  await pending;
  expect(button.disabled).toBe(false);
  expect(reload).toHaveBeenCalledTimes(1);
  expect(watch).toHaveBeenCalledWith(job);
});

test('partial cleanup can be explicitly retried after quarantine entries are removed', async () => {
  const elements = new Map<string, any>();
  const element = (id: string) => {
    if (!elements.has(id)) elements.set(id, {
      addEventListener() {}, style: {}, classList: { add() {}, remove() {} },
      disabled: false, hidden: true, textContent: '',
    });
    return elements.get(id);
  };
  const stored = new Map<string, string>();
  const confirm = mock(() => false);
  const makeUi = new Function('window', 'document', 'sessionStorage', 'fetch', 'confirm',
    readFileSync(new URL('./setup.js', import.meta.url), 'utf8') + `
    return { watchBlockSenderJob, retryBlockSenderCleanup,
      configure(api, reload) { apiJson = api; loadQuarantine = reload; },
      setUser(value) { isUser = value; }
    };`);
  const ui = makeUi(
    { location: { origin: 'https://mail.test', hostname: 'mail.test' } },
    { getElementById: element, querySelectorAll: () => [] },
    { getItem: (key: string) => stored.get(key), setItem: (key: string, value: string) => stored.set(key, value), removeItem: (key: string) => stored.delete(key) },
    () => new Promise(() => {}), confirm,
  );
  let finish!: (value: unknown) => void;
  const request = mock(() => new Promise(resolve => { finish = resolve; }));
  const reload = mock(() => {});
  ui.configure(request, reload);
  const job = { id: 'partial-job', target: 'example.com', blockDomain: true, status: 'partial', result: { deleted: 0, quarantineDeleted: 3, failures: [{ accountId: 'one', error: 'offline' }] } };
  ui.watchBlockSenderJob(job);
  expect(stored.get('carapamail_block_job')).toBe(job.id);
  expect(element('block-sender-retry').hidden).toBe(false);
  expect(request).not.toHaveBeenCalled(); // displaying failures never retries automatically
  await ui.retryBlockSenderCleanup(); // cancelled confirmation
  expect(request).not.toHaveBeenCalled();
  confirm.mockReturnValue(true);
  ui.setUser(true);
  await ui.retryBlockSenderCleanup();
  expect(request).not.toHaveBeenCalled();
  ui.setUser(false);
  const pending = ui.retryBlockSenderCleanup();
  await ui.retryBlockSenderCleanup();
  expect(request).toHaveBeenCalledTimes(1);
  expect(request).toHaveBeenCalledWith('/quarantine/block-sender-jobs/partial-job/retry', {
    method: 'POST', signal: expect.any(AbortSignal), body: JSON.stringify({ confirmed: true, confirmedTarget: 'example.com' }),
  });
  expect(confirm).toHaveBeenLastCalledWith(expect.stringContaining('example.com and all its subdomains'));
  finish({ ...job, id: 'retried-job', status: 'complete', result: { deleted: 2, quarantineDeleted: 0, failures: [] } });
  await pending;
  expect(element('block-sender-retry').hidden).toBe(true);
  expect(element('block-sender-retry').disabled).toBe(false);
  expect(stored.has('carapamail_block_job')).toBe(false);
  expect(element('block-sender-status').textContent).toContain('Cleanup complete');
});
