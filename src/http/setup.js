var API = window.location.origin;
var accounts = [];
var apiToken = sessionStorage.getItem('carapamail_token') || '';
var authMode = sessionStorage.getItem('carapamail_auth_mode') || ''; // 'admin', 'user', or ''
var ALLOW_SIGNUP = '{{ALLOW_SIGNUP}}' === 'true';
var HAS_TOKEN = '{{HAS_TOKEN}}' === 'true';
var PUBLIC_HOSTNAME = '{{PUBLIC_HOSTNAME}}' || window.location.hostname;
var SMTP_PORT = Number('{{SMTP_PORT}}') || 2525;
var SMTP_INSECURE_PORT = Number('{{SMTP_INSECURE_PORT}}') || 0;
var IMAP_PORT = Number('{{IMAP_PORT}}') || 1993;
var MCP_PORT = Number('{{MCP_PORT}}') || 3466;
var MCP_ENABLED = '{{MCP_ENABLED}}' === 'true';
var MCP_PUBLIC_URL = '{{MCP_PUBLIC_URL}}';
var isGuest = ALLOW_SIGNUP && HAS_TOKEN && (!apiToken);
var isUser = authMode === 'user';

// Known providers: correct IMAP/SMTP hosts (a naive imap.<domain> guess is wrong
// for several of these, e.g. Yahoo needs imap.mail.yahoo.com) plus the app-password
// help page. All of these reject the normal account password over IMAP/SMTP and
// require an app-specific password.
// smtpPort/smtpSecure default to 587/starttls; Yahoo & AOL (shared backend) need
// implicit TLS on 465 instead.
var MAIL_PROVIDERS = {
  'yahoo.com': { imap: 'imap.mail.yahoo.com', smtp: 'smtp.mail.yahoo.com', smtpPort: 465, smtpSecure: 'tls', label: 'Yahoo', appPw: 'https://login.yahoo.com/myaccount/security/' },
  'yahoo.co.uk': { imap: 'imap.mail.yahoo.com', smtp: 'smtp.mail.yahoo.com', smtpPort: 465, smtpSecure: 'tls', label: 'Yahoo', appPw: 'https://login.yahoo.com/myaccount/security/' },
  'yahoo.de': { imap: 'imap.mail.yahoo.com', smtp: 'smtp.mail.yahoo.com', smtpPort: 465, smtpSecure: 'tls', label: 'Yahoo', appPw: 'https://login.yahoo.com/myaccount/security/' },
  'ymail.com': { imap: 'imap.mail.yahoo.com', smtp: 'smtp.mail.yahoo.com', smtpPort: 465, smtpSecure: 'tls', label: 'Yahoo', appPw: 'https://login.yahoo.com/myaccount/security/' },
  'gmail.com': { imap: 'imap.gmail.com', smtp: 'smtp.gmail.com', label: 'Gmail', appPw: 'https://myaccount.google.com/apppasswords' },
  'googlemail.com': { imap: 'imap.gmail.com', smtp: 'smtp.gmail.com', label: 'Gmail', appPw: 'https://myaccount.google.com/apppasswords' },
  'outlook.com': { imap: 'outlook.office365.com', smtp: 'smtp.office365.com', label: 'Outlook', appPw: 'https://account.microsoft.com/security' },
  'hotmail.com': { imap: 'outlook.office365.com', smtp: 'smtp.office365.com', label: 'Outlook', appPw: 'https://account.microsoft.com/security' },
  'live.com': { imap: 'outlook.office365.com', smtp: 'smtp.office365.com', label: 'Outlook', appPw: 'https://account.microsoft.com/security' },
  'icloud.com': { imap: 'imap.mail.me.com', smtp: 'smtp.mail.me.com', label: 'iCloud', appPw: 'https://account.apple.com/account/manage' },
  'me.com': { imap: 'imap.mail.me.com', smtp: 'smtp.mail.me.com', label: 'iCloud', appPw: 'https://account.apple.com/account/manage' },
  'aol.com': { imap: 'imap.aol.com', smtp: 'smtp.aol.com', smtpPort: 465, smtpSecure: 'tls', label: 'AOL', appPw: 'https://login.aol.com/account/security/app-passwords' },
};

function providerFor(email) {
  if (!email || !email.includes('@')) return null;
  return MAIL_PROVIDERS[email.split('@')[1].toLowerCase()] || null;
}

// Show/hide the "use an App Password" hint for a known provider.
function updateProviderHint(email) {
  const hint = document.getElementById('provider-hint');
  if (!hint) return;
  const p = providerFor(email);
  if (!p) { hint.style.display = 'none'; hint.innerHTML = ''; return; }
  hint.innerHTML = '<strong>' + p.label + '</strong> requires an <strong>App Password</strong> — your normal '
    + p.label + ' password will be rejected here. Generate one and paste it (spaces are removed automatically) into the '
    + 'IMAP/SMTP password fields below. <a href="' + p.appPw + '" target="_blank" rel="noopener noreferrer">Create an App Password →</a>';
  hint.style.display = 'block';
}

// Values we auto-filled from the email domain, keyed by field id. A field is
// ours to update only while it still equals what we last wrote (or is empty) —
// once the user edits it by hand we leave it alone.
var autofilled = {};
function setAutofill(id, value) {
  const el = document.getElementById(id);
  if (!el) return;
  if (el.value === '' || el.value === autofilled[id]) {
    el.value = value;
    autofilled[id] = value;
  }
}

// Auto-fill IMAP/SMTP from email domain (provider-aware). Runs on every
// keystroke: because we track our own values, a partial mid-typing guess
// (e.g. "imap.gmail.co") is corrected once the full domain is known.
function applyEmailDefaults() {
  const email = document.getElementById('f-email').value.trim();
  updateProviderHint(email);
  const at = email.indexOf('@');
  const domain = at >= 0 ? email.slice(at + 1).toLowerCase() : '';
  if (!domain) return;
  const p = MAIL_PROVIDERS[domain];
  setAutofill('f-imapHost', p ? p.imap : 'imap.' + domain);
  setAutofill('f-smtpHost', p ? p.smtp : 'smtp.' + domain);
  setAutofill('f-imapUser', email);
  setAutofill('f-smtpUser', email);
  // IMAP is always 993/SSL; SMTP defaults to 587/STARTTLS unless the provider
  // overrides it (Yahoo/AOL use 465/implicit TLS).
  setAutofill('f-imapPort', '993');
  setAutofill('f-smtpPort', String((p && p.smtpPort) || 587));
  setAutofill('f-smtpSecure', (p && p.smtpSecure) || 'starttls');
}
document.getElementById('f-email').addEventListener('change', applyEmailDefaults);
document.getElementById('f-email').addEventListener('input', applyEmailDefaults);

async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (apiToken) {
    headers['Authorization'] = authMode === 'user' ? 'Basic ' + apiToken : 'Bearer ' + apiToken;
  }
  const res = await fetch(API + path, { headers, ...opts });
  if (res.status === 401) {
    if (apiToken) {
      apiToken = '';
      authMode = '';
      isUser = false;
      sessionStorage.removeItem('carapamail_token');
      sessionStorage.removeItem('carapamail_auth_mode');
      isGuest = ALLOW_SIGNUP && HAS_TOKEN;
    }
    if (!isGuest) showAuthPrompt();
    throw new Error('Unauthorized');
  }
  return res;
}

async function apiJson(path, opts = {}) {
  const res = await api(path, opts);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

function showAuthPrompt() {
  document.getElementById('auth-prompt').style.display = 'block';
  document.getElementById('main-ui').style.display = 'none';
  document.getElementById('user-email').focus();
}

function cancelAuthPrompt() {
  isGuest = true;
  document.getElementById('auth-prompt').style.display = 'none';
  document.getElementById('main-ui').style.display = 'block';
  document.getElementById('main-tabs').style.display = 'none';
  document.getElementById('accounts-list').innerHTML = '<div class="empty">Add your email account to get started with CarapaMail.<br><br><button class="primary" onclick="isGuest=false;showAuthPrompt();return false;">Login</button></div>';
}

async function submitToken() {
  const token = document.getElementById('auth-token').value.trim();
  if (!token) return;
  const errEl = document.getElementById('admin-login-error');
  if (errEl) errEl.textContent = '';

  // Validate the token with the server before updating UI
  try {
    const res = await fetch(API + '/api/accounts', {
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token }
    });
    if (!res.ok) {
      if (errEl) errEl.textContent = 'Invalid admin key';
      return;
    }
  } catch (err) {
    if (errEl) errEl.textContent = 'Connection failed: ' + err.message;
    return;
  }

  apiToken = token;
  authMode = 'admin';
  isUser = false;
  isGuest = false;
  sessionStorage.setItem('carapamail_token', token);
  sessionStorage.setItem('carapamail_auth_mode', 'admin');
  document.getElementById('auth-prompt').style.display = 'none';
  document.getElementById('main-ui').style.display = 'block';
  document.getElementById('logout-btn').style.display = 'inline-block';
  loadAccounts();
}

function showUserLogin() {
  document.getElementById('admin-login').style.display = 'none';
  document.getElementById('user-login').style.display = 'block';
  document.getElementById('user-email').focus();
}

function showAdminLogin() {
  document.getElementById('user-login').style.display = 'none';
  document.getElementById('admin-login').style.display = 'block';
  document.getElementById('auth-token').focus();
}

async function submitUserLogin() {
  const email = document.getElementById('user-email').value.trim();
  const password = document.getElementById('user-password').value;
  const errEl = document.getElementById('user-login-error');
  errEl.textContent = '';
  if (!email || !password) { errEl.textContent = 'Email and password required'; return; }

  // Validate credentials via /api/auth
  try {
    const res = await fetch(API + '/api/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json();
    if (!res.ok) { errEl.textContent = data.error || 'Login failed'; return; }

    // Store Basic auth token (base64 of email:password)
    apiToken = btoa(email + ':' + password);
    authMode = 'user';
    isUser = true;
    isGuest = false;
    sessionStorage.setItem('carapamail_token', apiToken);
    sessionStorage.setItem('carapamail_auth_mode', 'user');
    document.getElementById('auth-prompt').style.display = 'none';
    document.getElementById('main-ui').style.display = 'block';
    document.getElementById('logout-btn').style.display = 'inline-block';
    loadAccounts();
  } catch (err) {
    errEl.textContent = 'Login failed: ' + err.message;
  }
}

function logout() {
  apiToken = '';
  authMode = '';
  isUser = false;
  sessionStorage.removeItem('carapamail_token');
  sessionStorage.removeItem('carapamail_auth_mode');
  if (ALLOW_SIGNUP && HAS_TOKEN) {
    isGuest = true;
  }
  window.location.reload();
}



let statusMsgTimer = null;

function showMsg(text, type) {
  const el = document.getElementById('status-msg');
  clearTimeout(statusMsgTimer);
  el.textContent = text;
  el.className = 'status-' + type;
  statusMsgTimer = setTimeout(() => { el.className = ''; el.textContent = ''; }, 5000);
}

async function loadAccounts() {
  if (isGuest) {
    document.getElementById('main-ui').style.display = 'block';
    document.getElementById('main-tabs').style.display = 'none';
    document.getElementById('auth-prompt').style.display = 'block';
    document.getElementById('accounts-list').innerHTML = '';
    return;
  }

  if (!isUser) {
    document.getElementById('main-tabs').style.display = 'flex';
    const rulesNavTab = document.getElementById('tab-nav-rules');
    if (rulesNavTab) rulesNavTab.style.display = 'inline-block';
    const whitelistNavTab = document.getElementById('tab-nav-whitelist');
    if (whitelistNavTab) whitelistNavTab.style.display = 'inline-block';
    const statsNavTab = document.getElementById('tab-nav-stats');
    if (statsNavTab) statsNavTab.style.display = 'inline-block';
  } else {
    document.getElementById('main-tabs').style.display = 'flex';
    document.getElementById('add-btn').style.display = 'none';
  }

  try {
    accounts = await apiJson('/api/accounts');
    render();
    if (activeMainTab === 'quarantine') loadQuarantine();
    else if (activeMainTab === 'audit') loadAuditLogs();
    else if (activeMainTab === 'rules') loadRules();
    else if (activeMainTab === 'whitelist') loadWhitelist();
    else if (activeMainTab === 'stats') loadStats();
  } catch (e) {
    document.getElementById('accounts-list').innerHTML = '<div class="empty">Failed to load accounts</div>';
  }
}

var quarantinePage = 0;
var quarantinePageSize = 20;
var auditPage = 0;
var auditPageSize = 50;

var activeMainTab = 'accounts';
function switchMainTab(tab) {
  activeMainTab = tab;
  document.querySelectorAll('#main-tabs .tab').forEach(t => {
    t.classList.toggle('active', t.getAttribute('data-tab') === tab);
  });
  document.querySelectorAll('#main-ui > .tab-content').forEach(c => {
    c.classList.toggle('active', c.id === 'tab-' + tab);
  });
  if (tab === 'quarantine') { quarantinePage = 0; loadQuarantine(); const jobId = sessionStorage.getItem('carapamail_block_job'); if (jobId && !isUser && !isGuest) { clearTimeout(blockJobPoll); watchedBlockJob = jobId; refreshBlockSenderJob(jobId); } }
  else if (tab === 'audit') { auditPage = 0; loadAuditLogs(); }
  else if (tab === 'rules') loadRules();
  else if (tab === 'whitelist') {
    loadWhitelist();
    const id = sessionStorage.getItem('carapamail_whitelist_release');
    if (id) { watchedWhitelistRelease = id; refreshWhitelistRelease(id); }
  }
  else if (tab === 'stats') loadStats();
}

async function loadQuarantine() {
  const el = document.getElementById('quarantine-list');
  if (!el) return;
  try {
    const offset = quarantinePage * quarantinePageSize;
    const list = await apiJson('/quarantine?status=pending&limit=' + quarantinePageSize + '&offset=' + offset);
    if (list.length === 0 && quarantinePage === 0) {
      el.innerHTML = '<div class="empty">No messages in quarantine</div>';
      return;
    }
    let html = '<div class="table-wrap"><table style="table-layout:fixed; width:100%;"><thead><tr><th style="width:110px;">Date</th><th style="width:15%;">Sender</th><th style="width:25%;">Subject</th><th style="width:120px;">Decision</th><th style="width:145px;">Action</th></tr></thead><tbody>';
    html += list.map(e => {
      const preview = e.body_preview ? e.body_preview.substring(0, 100).replace(/\s+/g, ' ') : '';
      return `
      <tr data-ui="quarantine-entry" data-message-id="${escAttr(e.id)}" data-direction="${escAttr(e.direction)}">
        <td data-ui="quarantine-date" style="vertical-align:top; color:#888; font-size:12px;">
          <div>${new Date(e.created_at).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}</div>
          <div data-ui="quarantine-direction" style="font-size:11px; margin-top:4px;">${e.direction === 'outbound' ? 'Outbound' : 'Inbound'}</div>
          <div data-ui="quarantine-recipient" style="font-size:11px; margin-top:4px; white-space:normal; overflow-wrap:anywhere;">to: ${esc(e.to_addr || '')}</div>
        </td>
        <td data-ui="quarantine-sender" style="white-space:normal; overflow-wrap:anywhere; vertical-align:top;" title="${esc(e.from_addr || '')}">
          <div style="font-weight:500;">${esc(e.from_addr || '')}</div>
        </td>
        <td style="overflow:hidden; vertical-align:top;">
          <div data-ui="quarantine-subject" style="font-weight:500; white-space:normal; overflow-wrap:anywhere;" title="${esc(e.subject)}">${esc(e.subject || '(no subject)')}</div>
          <div style="font-size:11px;color:#666;margin-top:2px; display:-webkit-box; -webkit-line-clamp:3; -webkit-box-orient:vertical; overflow:hidden;" title="${esc(preview)}">${esc(preview)}${e.body_preview && e.body_preview.length > 100 ? '...' : ''}</div>
        </td>
        <td style="overflow:hidden; vertical-align:top;">
          <span class="status-pending">Blocked</span><br>
          <span class="reason-text" style="display:-webkit-box; -webkit-line-clamp:4; -webkit-box-orient:vertical; overflow:hidden;" title="${esc(e.reason)}">${esc(e.reason)}</span>
        </td>
        <td style="vertical-align:top;">
          <div style="display:flex;gap:4px;flex-wrap:wrap;">
            <button class="primary" style="padding:4px 8px;" onclick="releaseEntry('${e.id}', this)">Release</button>
            <button class="danger" style="padding:4px 8px;" onclick="deleteEntry('${e.id}', this)">Delete</button>
            ${!isUser && !isGuest && e.direction === 'inbound' ? `<button class="danger" data-ui="quarantine-block-sender" data-entry-id="${esc(e.id)}" data-sender="${esc(e.from_addr || '')}" style="padding:4px 8px;" onclick="blockSender(this)">Block sender</button>` : ''}
          </div>
        </td>
      </tr>
    `}).join('');
    html += '</tbody></table></div>';
    html += renderPagination(quarantinePage, list.length, quarantinePageSize, 'quarantine');
    el.innerHTML = html;
  } catch (e) {
    el.innerHTML = '<div class="empty">Failed to load quarantine</div>';
  }
}

async function releaseEntry(id, btn) {
  const originalText = btn.textContent;
  btn.textContent = 'Releasing...';
  btn.disabled = true;
  try {
    const result = await apiJson('/quarantine/' + id + '/release', { method: 'POST' });
    showMsg(result.alreadyReleased
      ? 'Blocked scan cache cleared; retry reading the message'
      : 'Message released and sender whitelisted', 'success');
    loadQuarantine();
  } catch (e) {
    showMsg('Release failed: ' + e.message, 'error');
    btn.textContent = originalText;
    btn.disabled = false;
  }
}

let pendingSenderBlock = null;
let openingSenderBlock = false;

async function blockSender(btn) {
  if (btn.disabled || isUser || isGuest || pendingSenderBlock || openingSenderBlock) return;
  openingSenderBlock = true;
  btn.disabled = true;
  try {
    const target = await apiJson('/quarantine/' + encodeURIComponent(btn.dataset.entryId) + '/block-sender', { signal: AbortSignal.timeout(15_000) });
    pendingSenderBlock = { ...target, entryId: btn.dataset.entryId, busy: false, button: btn };
    document.getElementById('block-sender-address').textContent = target.sender;
    const checkbox = document.getElementById('block-sender-domain');
    checkbox.checked = false;
    checkbox.disabled = !target.domain;
    updateBlockSenderConfirmation();
    document.getElementById('block-sender-overlay').classList.add('active');
    document.getElementById('block-sender-cancel').focus();
  } catch (error) {
    showMsg('Cannot block sender: ' + error.message, 'error');
  } finally {
    openingSenderBlock = false;
    btn.disabled = false;
  }
}

function updateBlockSenderConfirmation() {
  if (!pendingSenderBlock) return;
  const domain = document.getElementById('block-sender-domain').checked;
  const target = domain
    ? 'every sender at ' + pendingSenderBlock.domain + ' and all its subdomains'
    : pendingSenderBlock.sender;
  document.getElementById('block-sender-warning').textContent =
    'Block ' + target + ' for ALL accounts? Future matching mail will be permanently deleted by the scanner. Existing matching messages in every folder (including Spam and Trash), plus quarantine copies, will be permanently deleted in the background. This cannot be undone.';
}

function hideBlockSender() {
  if (pendingSenderBlock?.busy) return;
  document.getElementById('block-sender-overlay').classList.remove('active');
  const button = pendingSenderBlock?.button;
  pendingSenderBlock = null;
  button?.focus();
}

async function confirmBlockSender() {
  const pending = pendingSenderBlock;
  if (!pending || pending.busy || isUser || isGuest) return;
  const checkbox = document.getElementById('block-sender-domain');
  const blockDomain = checkbox.checked;
  const target = blockDomain ? pending.domain : pending.sender;
  if (!target) return;
  pending.busy = true;
  const buttons = Array.from(pending.button.closest('tr').querySelectorAll('button'));
  const submit = document.getElementById('block-sender-submit');
  const cancel = document.getElementById('block-sender-cancel');
  buttons.forEach(button => { button.disabled = true; });
  submit.disabled = cancel.disabled = checkbox.disabled = true;
  submit.textContent = 'Saving rule…';
  try {
    const job = await apiJson('/quarantine/' + encodeURIComponent(pending.entryId) + '/block-sender', {
      method: 'POST', signal: AbortSignal.timeout(15_000),
      body: JSON.stringify({ confirmed: true, blockDomain, confirmedTarget: target })
    });
    showMsg('Block rule saved. ' + job.result.quarantineDeleted + ' quarantine entries deleted. Mailbox cleanup is running in the background.', 'success');
    loadQuarantine();
    watchBlockSenderJob(job);
  } catch (error) {
    showMsg('Block and delete failed: ' + error.message + '. Some changes may already have completed; check before retrying.', 'error');
  } finally {
    pending.busy = false;
    buttons.forEach(button => { button.disabled = false; });
    submit.disabled = cancel.disabled = false;
    checkbox.disabled = !pending.domain;
    submit.textContent = 'Block and delete';
    hideBlockSender();
  }
}

let blockJobPoll = null;
let watchedBlockJob = null;
let retryableBlockJob = null;

function watchBlockSenderJob(job) {
  clearTimeout(blockJobPoll);
  watchedBlockJob = job.id;
  sessionStorage.setItem('carapamail_block_job', job.id);
  renderBlockSenderJob(job);
}

function renderBlockSenderJob(job) {
  const el = document.getElementById('block-sender-status');
  if (!el || watchedBlockJob !== job.id) return;
  retryableBlockJob = job.status === 'partial' ? job : null;
  document.getElementById('block-sender-retry').hidden = !retryableBlockJob;
  if (job.status === 'running') {
    el.textContent = 'Deleting existing mail for ' + job.target + ' in the background: ' + job.completedAccounts + '/' + job.totalAccounts + ' accounts checked' + (job.currentAccount ? ' — ' + job.currentAccount : '') + '.';
    blockJobPoll = setTimeout(() => refreshBlockSenderJob(job.id), 1500);
  } else {
    const result = job.result;
    el.textContent = job.status === 'complete'
      ? 'Cleanup complete for ' + job.target + ': ' + result.deleted + ' mailbox messages and ' + result.quarantineDeleted + ' quarantine copies deleted.'
      : 'Block rule saved for ' + job.target + '; cleanup incomplete. ' + (job.error || result?.failures.map(f => (f.accountId ? f.accountId + ': ' : '') + f.error).join('; ') || '') + ' Use Retry cleanup to finish.';
    if (job.status === 'complete') sessionStorage.removeItem('carapamail_block_job');
    loadQuarantine();
  }
}

async function retryBlockSenderCleanup() {
  const job = retryableBlockJob;
  const button = document.getElementById('block-sender-retry');
  if (!job || button.disabled || isUser || isGuest) return;
  if (!confirm('Reapply the block for ' + job.target + (job.blockDomain ? ' and all its subdomains' : '') + ' and retry permanent deletion across ALL accounts, including quarantine copies? This cannot be undone.')) return;
  button.disabled = true;
  try {
    const next = await apiJson('/quarantine/block-sender-jobs/' + encodeURIComponent(job.id) + '/retry', {
      method: 'POST', signal: AbortSignal.timeout(15_000),
      body: JSON.stringify({ confirmed: true, confirmedTarget: job.target })
    });
    loadQuarantine();
    watchBlockSenderJob(next);
  } catch (error) {
    showMsg('Cleanup retry failed: ' + error.message + '. Some changes may already have completed; check before retrying.', 'error');
  } finally {
    button.disabled = false;
  }
}

async function refreshBlockSenderJob(id) {
  if (isUser || isGuest || watchedBlockJob !== id) return;
  try {
    const job = await apiJson('/quarantine/block-sender-jobs/' + encodeURIComponent(id), { signal: AbortSignal.timeout(10_000) });
    renderBlockSenderJob(job);
  } catch (error) {
    if (watchedBlockJob !== id) return;
    document.getElementById('block-sender-status').textContent = 'Cleanup status unavailable: ' + error.message + '. The saved block rule remains active. Refresh the page to check again.';
  }
}

async function deleteEntry(id, btn) {
  if (!confirm('Permanently delete this message?')) return;
  btn.disabled = true;
  try {
    await apiJson('/quarantine/' + id, { method: 'DELETE' });
    showMsg('Message deleted', 'success');
    loadQuarantine();
  } catch (e) {
    showMsg('Delete failed: ' + e.message, 'error');
    btn.disabled = false;
  }
}

async function loadAuditLogs() {
  const el = document.getElementById('audit-list');
  if (!el) return;
  try {
    const offset = auditPage * auditPageSize;
    const list = await apiJson('/audit?limit=' + auditPageSize + '&offset=' + offset);
    if (list.length === 0 && auditPage === 0) {
      el.innerHTML = '<div class="empty">No audit logs available</div>';
      return;
    }
    let html = '<div class="table-wrap"><table style="table-layout:fixed; width:100%;"><thead><tr><th style="width:140px;">Date & Time</th><th style="width:85px;">Direction</th><th style="width:15%;">Sender / Recipient</th><th style="width:25%;">Subject</th><th style="width:85px;">Decision</th><th style="width:auto;">Reason</th></tr></thead><tbody>';
    html += list.map(e => {
      const badgeClass = e.action === 'pass' ? 'ok' : (e.action === 'quarantine' ? 'pending' : (e.action === 'block' ? 'err' : ''));
      return `
      <tr>
        <td style="white-space:nowrap; vertical-align:top; color:#888; font-size:12px;">${new Date(e.created_at).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })}</td>
        <td style="white-space:nowrap; vertical-align:top;">${esc(e.direction)}</td>
        <td style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; vertical-align:top;" title="${esc(e.from_addr || '')} &rarr; ${esc(e.to_addr || '')}">
          <div style="font-weight:500;">${esc(e.from_addr || '')}</div>
          <div style="font-size:11px; color:#888;">to: ${esc(e.to_addr || '')}</div>
        </td>
        <td style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; vertical-align:top;" title="${esc(e.subject || '')}">${esc(e.subject || '-')}</td>
        <td style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; vertical-align:top;"><span class="badge ${badgeClass ? 'badge-' + badgeClass : ''}">${esc(e.action)}</span></td>
        <td style="overflow:hidden; vertical-align:top;">
          <div style="font-size:12px;color:#ccc; display:-webkit-box; -webkit-line-clamp:3; -webkit-box-orient:vertical; overflow:hidden;" title="${esc(e.reason || '-')}">${esc(e.reason || '-')}</div>
        </td>
      </tr>
    `}).join('');
    html += '</tbody></table></div>';
    html += renderPagination(auditPage, list.length, auditPageSize, 'audit');
    el.innerHTML = html;
  } catch (e) {
    el.innerHTML = '<div class="empty">Failed to load audit logs: ' + esc(e.message) + '</div>';
  }
}

function renderPagination(page, count, pageSize, type) {
  const hasPrev = page > 0;
  const hasNext = count === pageSize;
  if (!hasPrev && !hasNext) return '';
  return '<div style="display:flex;align-items:center;justify-content:space-between;padding:12px 0;">'
    + '<button ' + (hasPrev ? 'onclick="paginateTo(\'' + type + '\',' + (page - 1) + ')"' : 'disabled') + ' style="padding:6px 14px;">&larr; Newer</button>'
    + '<span style="color:#888;font-size:13px;">Page ' + (page + 1) + '</span>'
    + '<button ' + (hasNext ? 'onclick="paginateTo(\'' + type + '\',' + (page + 1) + ')"' : 'disabled') + ' style="padding:6px 14px;">Older &rarr;</button>'
    + '</div>';
}

function paginateTo(type, page) {
  if (type === 'quarantine') { quarantinePage = page; loadQuarantine(); }
  else if (type === 'audit') { auditPage = page; loadAuditLogs(); }
}

async function loadRules() {
  const el = document.getElementById('rules-list');
  if (!el) return;
  try {
    const list = await apiJson('/rules');
    if (list.length === 0) {
      el.innerHTML = '<div class="empty">No custom rules configured</div>';
      return;
    }
    let html = '<div class="table-wrap"><table style="table-layout:fixed; width:100%;"><thead><tr><th style="width:10%;">Action</th><th style="width:10%;">Direction</th><th style="width:8%;">Field</th><th style="width:auto;">Pattern</th><th style="width:5%;">Prio</th><th style="width:12%;">Date</th><th style="width:110px;"></th></tr></thead><tbody>';
    html += list.map(e => `
      <tr>
        <td style="white-space:nowrap; vertical-align:top;">
          <span class="badge badge-${e.type === 'allow' ? 'ok' : (e.type === 'block' ? 'err' : 'pending')}">${e.type}</span>
        </td>
        <td style="white-space:nowrap; vertical-align:top; color:#888;">${esc(e.direction || 'both')}</td>
        <td style="white-space:nowrap; vertical-align:top; font-weight:500;">${esc(e.match_field)}</td>
        <td style="vertical-align:top; font-family:monospace; line-break:anywhere;">${esc(e.match_pattern)}</td>
        <td style="white-space:nowrap; vertical-align:top; text-align:center;">${e.priority || 0}</td>
        <td style="white-space:nowrap; vertical-align:top; color:#888;">${new Date(e.created_at).toLocaleDateString()}</td>
        <td style="vertical-align:top; text-align:right; white-space:nowrap;">
          <button style="padding:4px 8px;" onclick='editRule(${JSON.stringify(e).replace(/'/g, "&#39;")})'>Edit</button>
          <button class="danger" style="padding:4px 8px;" onclick="deleteRule('${e.id}')">Delete</button>
        </td>
      </tr>
    `).join('');
    html += '</tbody></table></div>';
    el.innerHTML = html;
  } catch (e) {
    el.innerHTML = '<div class="empty">Failed to load rules: ' + esc(e.message) + '</div>';
  }
}

let editingRuleId = null;

function showAddRuleForm() {
  editingRuleId = null;
  document.getElementById('rule-form').reset();
  document.getElementById('rule-form-error').textContent = '';
  document.getElementById('rule-form-title').textContent = 'Add Rule';
  document.getElementById('rule-submit').textContent = 'Save Rule';
  document.getElementById('rule-overlay').classList.add('active');
}

function editRule(rule) {
  editingRuleId = rule.id;
  document.getElementById('rule-form-error').textContent = '';
  document.getElementById('rule-form-title').textContent = 'Edit Rule';
  document.getElementById('rule-submit').textContent = 'Update Rule';
  document.getElementById('r-type').value = rule.type;
  document.getElementById('r-field').value = rule.match_field;
  document.getElementById('r-pattern').value = rule.match_pattern;
  document.getElementById('r-direction').value = rule.direction || 'both';
  document.getElementById('r-priority').value = rule.priority || 0;
  document.getElementById('rule-overlay').classList.add('active');
}

function hideRuleForm() {
  editingRuleId = null;
  document.getElementById('rule-overlay').classList.remove('active');
}

async function handleRuleSubmit(e) {
  e.preventDefault();
  const errEl = document.getElementById('rule-form-error');
  errEl.textContent = '';

  const data = {
    type: document.getElementById('r-type').value,
    match_field: document.getElementById('r-field').value,
    match_pattern: document.getElementById('r-pattern').value,
    direction: document.getElementById('r-direction').value,
    priority: parseInt(document.getElementById('r-priority').value, 10) || 0
  };

  const submitBtn = document.getElementById('rule-submit');
  submitBtn.disabled = true;
  submitBtn.textContent = 'Saving...';

  try {
    if (editingRuleId) {
      await apiJson('/rules/' + editingRuleId, { method: 'PUT', body: JSON.stringify(data) });
      showMsg('Rule updated', 'success');
    } else {
      await apiJson('/rules', { method: 'POST', body: JSON.stringify(data) });
      showMsg('Rule added successfully', 'success');
    }
    hideRuleForm();
    loadRules();
  } catch (err) {
    errEl.textContent = err.message;
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = editingRuleId ? 'Update Rule' : 'Save Rule';
  }
}

async function deleteRule(id) {
  if (!confirm('Are you sure you want to delete this rule?')) return;
  try {
    await apiJson('/rules/' + id, { method: 'DELETE' });
    showMsg('Rule deleted', 'success');
    loadRules();
  } catch (err) {
    showMsg('Failed to delete rule: ' + err.message, 'error');
  }
}

async function clearScanCache() {
  if (!confirm('Clear cached filter verdicts for blocked emails?\n\nThey will be re-scanned on next read, picking up any new allow rules. Verdicts that passed are kept.')) return;
  try {
    const r = await apiJson('/scans', { method: 'DELETE' });
    showMsg('Cleared ' + r.cleared + ' cached block' + (r.cleared === 1 ? '' : 's'), 'success');
  } catch (err) {
    showMsg('Failed to clear scan cache: ' + err.message, 'error');
  }
}

function whitelistAccountLabel(id) {
  if (id === 'default') return 'All accounts (global)';
  const account = accounts.find(account => account.id === id);
  if (account) return account.email;
  return 'Disconnected account: ' + id;
}

function groupWhitelistEntries(list) {
  const groups = new Map();
  for (const entry of list) {
    const key = JSON.stringify([entry.type, entry.pattern]);
    if (!groups.has(key)) groups.set(key, { type: entry.type, pattern: entry.pattern, entries: [] });
    groups.get(key).entries.push(entry);
  }
  return Array.from(groups.values());
}

async function loadWhitelist() {
  const el = document.getElementById('whitelist-list');
  if (!el) return;
  try {
    const list = await apiJson('/whitelist');
    if (list.length === 0) {
      el.innerHTML = '<div class="empty">No whitelist entries configured</div>';
      return;
    }
    let html = '<div class="table-wrap"><table style="table-layout:fixed; width:100%;"><thead><tr><th style="width:65px;">Type</th><th style="width:40%;">Pattern / Email</th><th>Accounts</th><th style="width:85px;"></th></tr></thead><tbody>';
    html += groupWhitelistEntries(list).map(group => {
      const ids = [...new Set(group.entries.map(e => e.account_id))];
      const allConnected = accounts.length > 0 && accounts.every(account => ids.includes(account.id));
      const extra = ids.filter(id => !accounts.some(account => account.id === id)).length;
      const summary = ids.includes('default') ? 'All accounts (global)' : allConnected ? 'All connected accounts (' + accounts.length + ')' + (extra ? ' + ' + extra + ' unlinked' : '') : ids.length + ' accounts';
      const details = group.entries.map(entry => `<div data-ui="whitelist-account" data-account-id="${escAttr(entry.account_id)}" style="margin-top:6px; overflow-wrap:anywhere;">
        ${esc(whitelistAccountLabel(entry.account_id))}
        <div style="font-size:12px; color:#888;">${esc(entry.source)} · ${new Date(entry.created_at).toLocaleDateString()}</div>
      </div>`).join('');
      const scope = ids.length === 1 ? details : `<details data-ui="whitelist-account-scope"><summary style="cursor:pointer;">${esc(summary)}</summary>${details}</details>`;
      const targets = ids.filter(id => !isUser || id !== 'default').map(id => ({ accountId: id, label: whitelistAccountLabel(id) }));
      return `<tr data-ui="whitelist-entry" data-pattern="${escAttr(group.pattern)}" data-type="${escAttr(group.type)}">
        <td style="vertical-align:top;"><span class="badge badge-ok">${esc(group.type)}</span></td>
        <td style="vertical-align:top; font-family:monospace; overflow-wrap:anywhere;">${esc(group.pattern)}</td>
        <td style="vertical-align:top; overflow-wrap:anywhere;">${scope}</td>
        <td style="vertical-align:top; text-align:right;">
          ${targets.length ? `<button class="danger" data-ui="whitelist-delete" data-type="${escAttr(group.type)}" data-pattern="${escAttr(group.pattern)}" data-targets="${escAttr(JSON.stringify(targets))}" style="padding:4px 8px;" onclick="deleteWhitelistGroup(this)">${targets.length > 1 ? 'Delete all' : 'Delete'}</button>` : '<span style="color:#888; font-size:12px;">Admin managed</span>'}
        </td>
      </tr>`;
    }).join('');
    html += '</tbody></table></div>';
    el.innerHTML = html;
  } catch (e) {
    el.innerHTML = '<div class="empty">Failed to load whitelist: ' + esc(e.message) + '</div>';
  }
}

function showAddWhitelistForm() {
  document.getElementById('whitelist-form').reset();
  document.getElementById('whitelist-scope').textContent = 'Applies to ' + (isUser ? 'your account' : 'all accounts, including future accounts') + ' and releases matching pending mail. Quarantined outgoing messages will also be sent to their recorded recipients. Domain entries include all its subdomains.';
  document.getElementById('whitelist-form-error').textContent = '';
  document.getElementById('whitelist-overlay').classList.add('active');
}

function hideWhitelistForm() {
  document.getElementById('whitelist-overlay').classList.remove('active');
}

async function handleWhitelistSubmit(e) {
  e.preventDefault();
  const errEl = document.getElementById('whitelist-form-error');
  errEl.textContent = '';

  const data = {
    type: document.getElementById('w-type').value,
    pattern: document.getElementById('w-pattern').value
  };

  const submitBtn = document.getElementById('whitelist-submit');
  if (submitBtn.disabled) return;
  submitBtn.disabled = true;
  submitBtn.textContent = 'Saving...';

  try {
    const result = await apiJson('/whitelist', { method: 'POST', signal: AbortSignal.timeout(15_000), body: JSON.stringify(data) });
    showMsg('Whitelist entry saved' + (isUser ? '' : ' for all accounts') + '. ' + result.releaseJob.released + ' quarantine entries released.', 'success');
    loadQuarantine();
    watchedWhitelistRelease = result.releaseJob.id;
    sessionStorage.setItem('carapamail_whitelist_release', result.releaseJob.id);
    renderWhitelistRelease(result.releaseJob);
    hideWhitelistForm();
    loadWhitelist();
  } catch (err) {
    errEl.textContent = err.message;
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = 'Add Entry';
  }
}

let watchedWhitelistRelease = null;
let whitelistReleasePoll = null;

function renderWhitelistRelease(job) {
  if (watchedWhitelistRelease !== job.id) return;
  clearTimeout(whitelistReleasePoll);
  const el = document.getElementById('whitelist-release-status');
  el.textContent = (job.status === 'running' ? 'Releasing mail for ' : 'Release finished for ') + job.pattern + ': ' + job.released + ' quarantine entries released, ' + job.relayed + ' messages delivered.';
  if (job.failures.length) el.textContent += ' Some messages could not be processed: ' + job.failures.map(f => f.error).join('; ');
  if (job.status === 'running') {
    whitelistReleasePoll = setTimeout(() => refreshWhitelistRelease(job.id), 1500);
  } else {
    sessionStorage.removeItem('carapamail_whitelist_release');
    loadQuarantine();
  }
}

async function refreshWhitelistRelease(id) {
  if (isGuest || watchedWhitelistRelease !== id) return;
  clearTimeout(whitelistReleasePoll);
  try {
    const job = await apiJson('/whitelist/release-jobs/' + encodeURIComponent(id), { signal: AbortSignal.timeout(10_000) });
    renderWhitelistRelease(job);
  } catch (error) {
    if (watchedWhitelistRelease !== id) return;
    document.getElementById('whitelist-release-status').textContent = 'Release status unavailable: ' + error.message + '. The whitelist entry remains saved. Reopen this tab to check again.';
  }
}

async function deleteWhitelistGroup(button) {
  if (button.disabled) return;
  const { type, pattern } = button.dataset;
  const targets = JSON.parse(button.dataset.targets);
  if (!confirm('Delete the whitelist entry for ' + pattern + ' from these accounts?\n\n' + targets.map(target => target.label).join('\n'))) return;
  button.disabled = true;
  let removed = 0;
  try {
    for (const target of targets) {
      await apiJson('/whitelist', {
        method: 'DELETE',
        body: JSON.stringify({ type, pattern, account_id: target.accountId })
      });
      removed++;
    }
    showMsg(targets.some(target => target.accountId === 'default') ? 'Global whitelist entry deleted' : 'Whitelist entry deleted from ' + removed + (removed === 1 ? ' account' : ' accounts'), 'success');
  } catch (err) {
    showMsg('Deleted from ' + removed + (removed === 1 ? ' account' : ' accounts') + '. Could not finish: ' + err.message, 'error');
  } finally {
    button.disabled = false;
    await loadWhitelist();
  }
}

async function loadStats() {
  const el = document.getElementById('stats-list');
  if (!el) return;
  try {
    const stats = await apiJson('/stats');
    if (!stats) {
      el.innerHTML = '<div class="empty">No stats available</div>';
      return;
    }
    el.innerHTML = `
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(200px, 1fr)); gap:16px;">
        <div class="card" style="background:rgba(34,211,238,0.05);border:1px solid rgba(34,211,238,0.2);text-align:center;">
          <div style="font-size:32px;font-weight:700;color:#22d3ee;margin-bottom:8px;">${stats.total || 0}</div>
          <div style="font-size:14px;color:#888;">Total Emails Scanned</div>
        </div>
        <div class="card" style="background:rgba(34,197,94,0.05);border:1px solid rgba(34,197,94,0.2);text-align:center;">
          <div style="font-size:32px;font-weight:700;color:#22c55e;margin-bottom:8px;">${stats.passed || 0}</div>
          <div style="font-size:14px;color:#888;">Passed</div>
        </div>
        <div class="card" style="background:rgba(239,68,68,0.05);border:1px solid rgba(239,68,68,0.2);text-align:center;">
          <div style="font-size:32px;font-weight:700;color:#ef4444;margin-bottom:8px;">${stats.rejected || 0}</div>
          <div style="font-size:14px;color:#888;">Rejected</div>
        </div>
        <div class="card" style="background:rgba(234,179,8,0.05);border:1px solid rgba(234,179,8,0.2);text-align:center;">
          <div style="font-size:32px;font-weight:700;color:#eab308;margin-bottom:8px;">${stats.quarantined || 0}</div>
          <div style="font-size:14px;color:#888;">Total Quarantined</div>
        </div>
        <div class="card" style="background:rgba(168,85,247,0.05);border:1px solid rgba(168,85,247,0.2);text-align:center;">
          <div style="font-size:32px;font-weight:700;color:#a855f7;margin-bottom:8px;">${stats.pending_quarantine || 0}</div>
          <div style="font-size:14px;color:#888;">Pending Review</div>
        </div>
      </div>
    `;
  } catch (e) {
    el.innerHTML = '<div class="empty">Failed to load stats: ' + esc(e.message) + '</div>';
  }
}

function render() {
  const el = document.getElementById('accounts-list');
  if (accounts.length === 0) {
    el.innerHTML = '<div class="empty">No accounts configured. Click "Add Account" to get started.</div>';
    return;
  }
  let html = '';
  if (isUser && accounts.length > 0) {
    const a = accounts[0];
    html += `<div class="card" style="background:rgba(34,211,238,0.05);border:1px solid rgba(34,211,238,0.2);">
      <p style="font-weight:500;margin-bottom:8px;color:#fff;">Mail client settings</p>
      <div style="font-size:13px;line-height:1.8;color:#ccc;">
        <strong style="color:#fff;">IMAP:</strong> ${esc(PUBLIC_HOSTNAME)}:${IMAP_PORT}<br>
        <strong style="color:#fff;">SMTP:</strong> ${esc(PUBLIC_HOSTNAME)}:${SMTP_PORT} (STARTTLS)${SMTP_INSECURE_PORT ? '<br>\n        <strong style="color:#fff;">SMTP (plain):</strong> ' + esc(PUBLIC_HOSTNAME) + ':' + SMTP_INSECURE_PORT + ' (no encryption)' : ''}<br>
        <strong style="color:#fff;">Username:</strong> ${esc(a.email)}<br>
        <strong style="color:#fff;">Password:</strong> your CarapaMail password
      </div>
    </div>`;
    if (MCP_ENABLED && a.mcpTokenSet) {
      const mcpUrl = MCP_PUBLIC_URL || ('https://' + PUBLIC_HOSTNAME + ':' + MCP_PORT + '/mcp');
      html += `<div class="card" style="background:rgba(168,85,247,0.05);border:1px solid rgba(168,85,247,0.2);">
        <p style="font-weight:500;margin-bottom:8px;color:#fff;">MCP connection</p>
        <div style="font-size:13px;line-height:1.8;color:#ccc;">
          <p style="margin-bottom:8px;">Connect Claude or other MCP clients to your mailbox:</p>
          <div style="background:rgba(0,0,0,0.4);border-radius:8px;padding:12px;font-family:monospace;font-size:12px;word-break:break-all;color:#e2e8f0;position:relative;">            
          <span style="color:#9ca3af;">$</span> claude mcp add --transport http carapamail ${esc(mcpUrl)} <br> --header <span style="color:#fbbf24;">"Authorization: Bearer &lt;your-mcp-token&gt;"</span>
          <br>
          <button onclick="navigator.clipboard.writeText('claude mcp add --transport http carapamail ${esc(mcpUrl)} --header \\&quot;Authorization: Bearer <TOKEN>\\&quot;')" style="position:absolute;top:8px;right:8px;background:rgba(255,255,255,0.1);border:1px solid rgba(255,255,255,0.2);border-radius:4px;padding:2px 8px;font-size:11px;color:#ccc;cursor:pointer;">Copy</button>
          <br>
          <p style="margin-bottom:8px;">Verify claude registered the mcp server</p>
          <span style="color:#9ca3af;">$</span> claude mcp list</span><br><br>           
          </div>
          <p style="margin-top:8px;font-size:12px;color:#9ca3af;">Use the MCP token you set in your account settings above.</p>         
        </div>
      </div>`;
    }
  }
  html += accounts.map(a => `
    <div class="card">
      <h3>${esc(a.id)}</h3>
      <div class="meta">${esc(a.email)}</div>
      <div class="servers">
        <span>IMAP: ${esc(a.imap.host)}:${a.imap.port}</span>
        <span>SMTP: ${esc(a.smtp.host || '(not set)')}:${a.smtp.port}</span>
      </div>
      <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap;">
        ${a.inboundEnabled ? '<span class="badge badge-ok">Inbound</span>' : '<span class="badge badge-err">Inbound off</span>'}
        ${a.outboundEnabled ? '<span class="badge badge-ok">Outbound</span>' : '<span class="badge badge-err">Outbound off</span>'}
        ${a.mcpReceiveEnabled ? '<span class="badge badge-ok">MCP read</span>' : '<span class="badge badge-err">MCP read off</span>'}
        ${a.mcpSendEnabled ? '<span class="badge badge-ok">MCP send</span>' : '<span class="badge badge-pending">MCP send off</span>'}
        ${a.mcpDeleteEnabled ? '<span class="badge badge-ok">MCP delete</span>' : '<span class="badge badge-pending">MCP delete off</span>'}
        ${a.mcpDraftEnabled ? '<span class="badge badge-ok">MCP drafts</span>' : '<span class="badge badge-pending">MCP drafts off</span>'}
        ${a.mcpTokenSet ? '<span class="badge badge-ok">Token set</span>' : '<span class="badge badge-err">No token</span>'}
      </div>
      <div class="actions">
        <button onclick="testConn('${esc(a.id)}', this)">Test Connection</button>
        <button onclick="sendTestMail('${esc(a.id)}', this)">Send Test Mail</button>
        <button onclick="showEditForm('${esc(a.id)}')">Edit</button>
        <button onclick="showPromptsForm('${esc(a.id)}')">Prompts</button>
        <button class="danger" onclick="deleteAcc('${esc(a.id)}')">Delete</button>
      </div>
    </div>
  `).join('');
  el.innerHTML = html;
}

function escAttr(s) {
  return esc(s).replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

function esc(s) {
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}

function generateToken() {
  const arr = new Uint8Array(24);
  crypto.getRandomValues(arr);
  const token = Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
  const input = document.getElementById('f-mcpToken');
  input.value = token;
  input.type = 'text';
  document.getElementById('f-mcpTokenStatus').textContent = 'Generated. Copy this token before saving — it won\'t be shown again.';
}

function showAddForm() {
  document.getElementById('form-title').textContent = 'Add Account';
  document.getElementById('form-submit').textContent = 'Add Account';
  document.getElementById('f-mode').value = 'add';
  document.getElementById('f-id').disabled = false;
  document.getElementById('account-form').reset();
  document.getElementById('f-imapPort').value = '993';
  document.getElementById('f-smtpPort').value = '587';
  document.getElementById('f-mcpToken').value = '';
  document.getElementById('f-mcpToken').type = 'password';
  document.getElementById('f-mcpTokenStatus').textContent = '';
  document.getElementById('f-webhookTokenStatus').textContent = '';
  document.getElementById('form-error').textContent = '';
  // Seed the defaults as "ours" so provider detection can upgrade them
  // (e.g. Yahoo 587/STARTTLS -> 465/TLS) without treating them as user edits.
  autofilled = { 'f-imapPort': '993', 'f-smtpPort': '587', 'f-smtpSecure': 'starttls' };
  updateProviderHint('');
  document.getElementById('form-overlay').classList.add('active');
}

function showEditForm(id) {
  const acc = accounts.find(a => a.id === id);
  if (!acc) return;
  document.getElementById('form-title').textContent = isUser ? 'My Account' : 'Edit Account';
  document.getElementById('form-submit').textContent = 'Save Changes';
  document.getElementById('f-mode').value = id;
  document.getElementById('f-id').value = id;
  document.getElementById('f-id').disabled = true;
  document.getElementById('f-email').value = acc.email;
  document.getElementById('f-localPassword').value = '';
  document.getElementById('f-imapHost').value = acc.imap.host;
  document.getElementById('f-imapPort').value = acc.imap.port;
  document.getElementById('f-imapUser').value = acc.imap.user;
  document.getElementById('f-imapPass').value = '';
  document.getElementById('f-smtpHost').value = acc.smtp.host;
  document.getElementById('f-smtpPort').value = acc.smtp.port;
  document.getElementById('f-smtpUser').value = acc.smtp.user;
  document.getElementById('f-smtpPass').value = '';
  document.getElementById('f-smtpSecure').value = acc.smtp.secure || 'starttls';
  document.getElementById('f-inboundEnabled').checked = acc.inboundEnabled !== false;
  document.getElementById('f-outboundEnabled').checked = acc.outboundEnabled !== false;
  document.getElementById('f-mcpReceiveEnabled').checked = acc.mcpReceiveEnabled !== false;
  document.getElementById('f-mcpSendEnabled').checked = acc.mcpSendEnabled === true;
  document.getElementById('f-mcpDeleteEnabled').checked = acc.mcpDeleteEnabled === true;
  document.getElementById('f-mcpDraftEnabled').checked = acc.mcpDraftEnabled === true;
  document.getElementById('f-mcpToken').value = '';
  document.getElementById('f-mcpTokenStatus').textContent = acc.mcpTokenSet ? 'Token is set. Leave blank to keep, or enter a new one.' : 'No token set.';
  document.getElementById('f-webhookUrl').value = acc.webhookUrl || '';
  document.getElementById('f-webhookToken').value = '';
  document.getElementById('f-webhookTokenClear').checked = false;
  document.getElementById('f-webhookTokenStatus').textContent = acc.webhookTokenSet ? 'Token is set. Leave blank to keep, or enter a new one.' : 'No token set.';
  document.getElementById('form-error').textContent = '';
  // Editing an existing account: never auto-overwrite its saved values.
  autofilled = {};
  updateProviderHint(acc.email);
  document.getElementById('form-overlay').classList.add('active');
}

function hideForm() {
  document.getElementById('form-overlay').classList.remove('active');
}

async function handleSubmit(e) {
  e.preventDefault();
  const mode = document.getElementById('f-mode').value;
  const errEl = document.getElementById('form-error');
  errEl.textContent = '';

  const data = {};
  const fields = ['id', 'email', 'localPassword', 'imapHost', 'imapPort', 'imapUser', 'imapPass', 'smtpHost', 'smtpPort', 'smtpUser', 'smtpPass', 'smtpSecure'];
  for (const f of fields) {
    const val = document.getElementById('f-' + f).value;
    if (val) {
      data[f] = (f === 'imapPort' || f === 'smtpPort') ? parseInt(val) : val;
    }
  }
  // App passwords (Yahoo/Gmail/etc.) are shown grouped with spaces that are
  // display-only — strip all whitespace so a pasted value authenticates.
  if (data.imapPass) data.imapPass = data.imapPass.replace(/\s+/g, '');
  if (data.smtpPass) data.smtpPass = data.smtpPass.replace(/\s+/g, '');
  data.inboundEnabled = document.getElementById('f-inboundEnabled').checked;
  data.outboundEnabled = document.getElementById('f-outboundEnabled').checked;
  data.mcpReceiveEnabled = document.getElementById('f-mcpReceiveEnabled').checked;
  data.mcpSendEnabled = document.getElementById('f-mcpSendEnabled').checked;
  data.mcpDeleteEnabled = document.getElementById('f-mcpDeleteEnabled').checked;
  data.mcpDraftEnabled = document.getElementById('f-mcpDraftEnabled').checked;
  const mcpToken = document.getElementById('f-mcpToken').value;
  if (mcpToken) data.mcpToken = mcpToken;
  // Webhook: in edit mode an empty URL clears it; the token is write-only (blank keeps it)
  const webhookUrl = document.getElementById('f-webhookUrl').value.trim();
  const webhookToken = document.getElementById('f-webhookToken').value;
  if (webhookUrl || mode !== 'add') data.webhookUrl = webhookUrl;
  if (webhookToken) data.webhookToken = webhookToken;
  else if (document.getElementById('f-webhookTokenClear').checked) data.webhookToken = '';
  const submitBtn = document.getElementById('form-submit');
  try {
    if (mode === 'add') {
      if (!data.localPassword) { errEl.textContent = 'Local password is required'; return false; }
      if (!data.imapPass) { errEl.textContent = 'IMAP password is required'; return false; }
      submitBtn.textContent = 'Validating...';
      submitBtn.disabled = true;
      const result = await apiJson('/api/accounts', { method: 'POST', body: JSON.stringify(data) });
      // Auto-login as the newly created account
      if (isGuest) {
        apiToken = btoa(data.email + ':' + data.localPassword);
        authMode = 'user';
        isUser = true;
        isGuest = false;
        sessionStorage.setItem('carapamail_token', apiToken);
        sessionStorage.setItem('carapamail_auth_mode', 'user');
        document.getElementById('logout-btn').style.display = 'inline-block';
        document.getElementById('auth-prompt').style.display = 'none';
      }
      showMsg('Account added' + (result.smtp === false ? ' (SMTP not verified)' : ''), 'success');
    } else {
      // Edit mode: only send changed fields (skip empty passwords)
      if (!data.localPassword) delete data.localPassword;
      if (!data.imapPass) delete data.imapPass;
      if (!data.smtpPass) delete data.smtpPass;
      delete data.id;
      await apiJson('/api/accounts/' + mode, { method: 'PUT', body: JSON.stringify(data) });
      showMsg('Account updated', 'success');
    }
    hideForm();
    loadAccounts();
  } catch (err) {
    errEl.textContent = err.message;
  } finally {
    submitBtn.textContent = mode === 'add' ? 'Add Account' : 'Save Changes';
    submitBtn.disabled = false;
  }
  return false;
}

async function testConn(id, btn) {
  btn.textContent = 'Testing...';
  btn.disabled = true;
  try {
    const acc = accounts.find(a => a.id === id);
    const r = await apiJson('/api/accounts/' + id + '/test', { method: 'POST' });
    const parts = [];
    if (acc && acc.inboundEnabled) parts.push('IMAP: ' + (r.imap ? 'OK' : 'FAILED'));
    if (acc && acc.outboundEnabled) parts.push('SMTP: ' + (r.smtp ? 'OK' : 'FAILED'));
    if (parts.length === 0) parts.push('No services enabled');
    if (r.error) parts.push(r.error);
    const allOk = (!acc?.inboundEnabled || r.imap) && (!acc?.outboundEnabled || r.smtp);
    showMsg(parts.join(' | '), allOk ? 'success' : 'error');
  } catch (err) {
    showMsg('Test failed: ' + err.message, 'error');
  }
  btn.textContent = 'Test Connection';
  btn.disabled = false;
}

async function sendTestMail(id, btn) {
  const destination = prompt('Enter destination email for test mail:');
  if (!destination) return;
  const originalText = btn.textContent;
  btn.textContent = 'Sending...';
  btn.disabled = true;
  try {
    const r = await apiJson('/api/accounts/' + id + '/test-mail', {
      method: 'POST',
      body: JSON.stringify({ to: destination }),
    });
    showMsg('Test mail sent to ' + destination + ' (decision: ' + r.decision + ')', r.decision === 'pass' ? 'success' : 'error');
  } catch (err) {
    showMsg('Test mail failed: ' + err.message, 'error');
  }
  btn.textContent = originalText;
  btn.disabled = false;
}

async function deleteAcc(id) {
  if (!confirm('Delete account "' + id + '"? This cannot be undone.')) return;
  try {
    const opts = { method: 'DELETE' };
    if (isUser) {
      const password = prompt('Enter your CarapaMail password to confirm deletion:');
      if (!password) return;
      opts.body = JSON.stringify({ password });
    }
    await apiJson('/api/accounts/' + id, opts);
    showMsg('Account deleted', 'success');
    if (isUser) {
      logout();
      return;
    }
    loadAccounts();
  } catch (err) {
    showMsg('Delete failed: ' + err.message, 'error');
  }
}

function setPromptMode(name, mode) {
  const radios = document.querySelectorAll('input[name="p-mode-' + name + '"]');
  radios.forEach(r => { r.checked = r.value === mode; });
  togglePromptTextarea(name);
}

function getPromptMode(name) {
  const checked = document.querySelector('input[name="p-mode-' + name + '"]:checked');
  return checked ? checked.value : 'default';
}

function togglePromptTextarea(name) {
  const mode = getPromptMode(name);
  const ids = { inbound: 'p-inbound', outbound: 'p-outbound', agent: 'p-agent' };
  const ta = document.getElementById(ids[name]);
  ta.disabled = mode === 'default';
  ta.style.opacity = mode === 'default' ? '0.5' : '1';
}

function showPromptsForm(id) {
  const acc = accounts.find(a => a.id === id);
  if (!acc) return;
  document.getElementById('p-accountId').value = id;
  document.getElementById('p-inbound').value = acc.customInboundPrompt || '';
  document.getElementById('p-outbound').value = acc.customOutboundPrompt || '';
  document.getElementById('p-agent').value = acc.customAgentPrompt || '';

  // Apply admin restrictions to UI
  ['inbound', 'outbound', 'agent'].forEach(name => {
    const overrideRadio = document.querySelector('input[name="p-mode-' + name + '"][value="replace"]');
    const appendRadio = document.querySelector('input[name="p-mode-' + name + '"][value="append"]');

    if (overrideRadio) overrideRadio.disabled = !window.ALLOW_PROMPT_OVERRIDE;
    if (appendRadio) appendRadio.disabled = !window.ALLOW_PROMPT_APPEND;

    if (overrideRadio && !window.ALLOW_PROMPT_OVERRIDE) {
      overrideRadio.parentElement.style.opacity = '0.5';
      overrideRadio.parentElement.title = 'Admin has disabled custom prompt overrides';
    }
    if (appendRadio && !window.ALLOW_PROMPT_APPEND) {
      appendRadio.parentElement.style.opacity = '0.5';
      appendRadio.parentElement.title = 'Admin has disabled custom prompt appending';
    }
  });

  const inboundMode = (!window.ALLOW_PROMPT_OVERRIDE && acc.customInboundPromptMode === 'replace') || (!window.ALLOW_PROMPT_APPEND && acc.customInboundPromptMode === 'append') ? 'default' : (acc.customInboundPromptMode || 'default');
  const outboundMode = (!window.ALLOW_PROMPT_OVERRIDE && acc.customOutboundPromptMode === 'replace') || (!window.ALLOW_PROMPT_APPEND && acc.customOutboundPromptMode === 'append') ? 'default' : (acc.customOutboundPromptMode || 'default');
  const agentMode = (!window.ALLOW_PROMPT_OVERRIDE && acc.customAgentPromptMode === 'replace') || (!window.ALLOW_PROMPT_APPEND && acc.customAgentPromptMode === 'append') ? 'default' : (acc.customAgentPromptMode || 'default');

  setPromptMode('inbound', inboundMode);
  setPromptMode('outbound', outboundMode);
  setPromptMode('agent', agentMode);
  document.getElementById('prompts-error').textContent = '';
  switchPromptTab('inbound');
  document.getElementById('prompts-overlay').classList.add('active');
}

function hidePrompts() {
  document.getElementById('prompts-overlay').classList.remove('active');
}

function switchPromptTab(name) {
  document.querySelectorAll('#prompts-overlay .tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('#prompts-overlay .tab-content').forEach(t => t.classList.remove('active'));
  document.querySelector('#prompts-overlay .tab[onclick*="' + name + '"]').classList.add('active');
  document.getElementById('ptab-' + name).classList.add('active');
}

async function handlePromptsSave() {
  const id = document.getElementById('p-accountId').value;
  const errEl = document.getElementById('prompts-error');
  errEl.textContent = '';
  const data = {
    customInboundPrompt: document.getElementById('p-inbound').value,
    customOutboundPrompt: document.getElementById('p-outbound').value,
    customAgentPrompt: document.getElementById('p-agent').value,
    customInboundPromptMode: getPromptMode('inbound'),
    customOutboundPromptMode: getPromptMode('outbound'),
    customAgentPromptMode: getPromptMode('agent'),
  };
  const btn = document.getElementById('prompts-submit');
  btn.textContent = 'Saving...';
  btn.disabled = true;
  try {
    await apiJson('/api/accounts/' + id, { method: 'PUT', body: JSON.stringify(data) });
    hidePrompts();
    showMsg('Prompts updated', 'success');
    loadAccounts();
  } catch (err) {
    errEl.textContent = err.message;
  } finally {
    btn.textContent = 'Save Prompts';
    btn.disabled = false;
  }
}

// Click outside form to close
document.getElementById('form-overlay').addEventListener('click', function (e) {
  if (e.target === this) hideForm();
});
document.getElementById('prompts-overlay').addEventListener('click', function (e) {
  if (e.target === this) hidePrompts();
});
document.getElementById('rule-overlay').addEventListener('click', function (e) {
  if (e.target === this) hideRuleForm();
});
document.getElementById('whitelist-overlay').addEventListener('click', function (e) {
  if (e.target === this) hideWhitelistForm();
});

// Show logout button if user has a saved token
if (apiToken) {
  document.getElementById('logout-btn').style.display = 'inline-block';
} else if (!isGuest && HAS_TOKEN) {
  showAuthPrompt();
}

if (ALLOW_SIGNUP) {
  const cancelBtn = document.getElementById('auth-cancel-btn');
  if (cancelBtn) cancelBtn.style.display = 'inline';
}

loadAccounts();
