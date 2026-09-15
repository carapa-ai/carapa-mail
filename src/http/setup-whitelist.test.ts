// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, mock, test } from 'bun:test';
import { readFileSync } from 'node:fs';

function makeUi() {
  const elements = new Map<string, any>();
  const element = (id: string) => {
    if (!elements.has(id)) elements.set(id, { addEventListener() {}, innerHTML: '', style: {}, classList: { add() {}, remove() {} } });
    return elements.get(id);
  };
  const confirm = mock(() => true);
  const create = new Function('window', 'document', 'sessionStorage', 'fetch', 'confirm',
    readFileSync(new URL('./setup.js', import.meta.url), 'utf8') + `
    return { loadWhitelist, deleteWhitelistGroup,
      configure(api, notify, accountList) { apiJson = api; showMsg = notify; accounts = accountList; }
    };`);
  return { ui: create(
    { location: { origin: 'https://mail.test', hostname: 'mail.test' } },
    { getElementById: element, querySelectorAll: () => [], createElement: () => ({ textContent: '', get innerHTML() { return this.textContent.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;'); } }) },
    { getItem: () => null }, () => new Promise(() => {}), confirm,
  ), element, confirm };
}

test('identical whitelist patterns render once with connected and global account scopes', async () => {
  const { ui, element } = makeUi();
  const rows = ['one', 'two', 'three', 'four'].map(account_id => ({ account_id, type: 'email', pattern: 'news@example.com', source: 'manual', created_at: '2026-09-15' }));
  rows.push({ account_id: 'default', type: 'domain', pattern: 'legacy.example.com', source: 'manual', created_at: '2026-09-01' });
  ui.configure(mock(async () => rows), mock(() => {}), ['one', 'two', 'three', 'four'].map(id => ({ id, email: id + '@owner.test' })));
  await ui.loadWhitelist();
  const html = element('whitelist-list').innerHTML;
  expect(html.match(/data-ui="whitelist-entry"/g)?.length).toBe(2);
  expect(html).toContain('All connected accounts (4)');
  for (const id of ['one', 'two', 'three', 'four']) expect(html).toContain(id + '@owner.test');
  expect(html).toContain('All accounts (global)');
  expect(html).toContain('data-targets="[{&quot;accountId&quot;:');
  expect(html).toContain('data-ui="whitelist-account-scope"');
});

test('group deletion confirms exact account targets, stops on failure, and refreshes partial results', async () => {
  const { ui, confirm } = makeUi();
  const notify = mock(() => {});
  const request = mock(async (_path: string, options?: { method: string; body: string }) => {
    if (!options) return [];
    if (JSON.parse(options.body).account_id === 'two') throw new Error('Connection failed');
    return { deleted: true };
  });
  const button = { disabled: false, dataset: {
    type: 'domain', pattern: 'example.com',
    targets: JSON.stringify(['one', 'two', 'three'].map(accountId => ({ accountId, label: accountId + '@owner.test' }))),
  } };
  ui.configure(request, notify, []);
  confirm.mockReturnValue(false);
  await ui.deleteWhitelistGroup(button);
  expect(request).not.toHaveBeenCalled();
  confirm.mockReturnValue(true);
  await ui.deleteWhitelistGroup(button);
  expect(confirm).toHaveBeenLastCalledWith('Delete the whitelist entry for example.com from these accounts?\n\none@owner.test\ntwo@owner.test\nthree@owner.test');
  const mutations = request.mock.calls.filter(([, options]) => options?.method === 'DELETE');
  expect(mutations.map(([, options]) => JSON.parse(options!.body).account_id)).toEqual(['one', 'two']);
  expect(notify).toHaveBeenCalledWith('Deleted from 1 account. Could not finish: Connection failed', 'error');
  expect(request).toHaveBeenLastCalledWith('/whitelist');
  expect(button.disabled).toBe(false);
});
