import {
  encryptMailboxMessage, deriveMailboxReplyKey, decryptMailboxReply,
  fromBase64url, randomBase64url,
} from './mailbox-crypto.js';

const $ = (id) => document.getElementById(id);
const MESSAGE_MARKER = '<!-- lynx-mailbox:v1 -->';
const LOCAL_KEY = 'lynx-mailbox-local-v1';
const MAX_SENT = 30;
const MAX_REPLIES = 50;
const STATUS_LABELS = {
  applied: '已入账', needs_info: '需要补充', rejected: '未入账', needs_review: '需人工确认', ignored: '已忽略',
};

const statusEl = $('status');
const statusTextEl = $('statusText');
const fatalEl = $('fatal');
const fatalTextEl = $('fatalText');
const noticeEl = $('formNotice');
const draftEl = $('draftResult');
const submitLinkEl = $('githubSubmitLink');
const tradeForm = $('tradeForm');
const textForm = $('textForm');
const replyList = $('replyList');
const sentList = $('sentList');

let config = null;
let replyKey = null;
let today = '';
let refreshing = false;
let lastSync = 0;
let busy = false;
let currentDraftId = null;

function setStatus(kind, text) {
  statusEl.dataset.kind = kind;
  statusTextEl.textContent = text;
}

function showFatal(message) {
  fatalTextEl.textContent = message;
  fatalEl.hidden = false;
  setStatus('offline', '无法打开');
  tradeForm.hidden = true;
  textForm.hidden = true;
  $('refreshMailbox').disabled = true;
}

function setNotice(kind, text) {
  noticeEl.dataset.kind = kind;
  noticeEl.textContent = text;
}

function shanghaiToday() {
  return new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Shanghai' }).format(new Date());
}

function loadLocal() {
  try {
    const parsed = JSON.parse(localStorage.getItem(LOCAL_KEY) || 'null');
    if (parsed && Array.isArray(parsed.sent) && Array.isArray(parsed.replies)) return parsed;
  } catch {}
  return { version: 1, sent: [], replies: [] };
}

function saveLocal(value) {
  value.version = 1;
  value.sent = value.sent.slice(0, MAX_SENT);
  value.replies = value.replies.slice(0, MAX_REPLIES);
  try { localStorage.setItem(LOCAL_KEY, JSON.stringify(value)); } catch {}
}

function githubIssueUrl(path) {
  const url = `https://github.com/${encodeURIComponent(config.owner)}/${encodeURIComponent(config.repo)}/${path}`;
  return url;
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleString('zh-CN', {
    timeZone: 'Asia/Shanghai', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false,
  });
}

function safeGithubHref(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.hostname === 'github.com' ? url.href : null;
  } catch { return null; }
}

function badge(status) {
  const span = document.createElement('span');
  span.className = `mailbox-badge badge-${status}`;
  span.textContent = STATUS_LABELS[status] || '已处理';
  return span;
}

function renderSent(local) {
  sentList.replaceChildren();
  const sent = [...local.sent].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
  $('sentEmpty').hidden = sent.length > 0;
  for (const record of sent) {
    const article = document.createElement('article');
    article.className = 'mailbox-item';
    const head = document.createElement('div');
    head.className = 'mailbox-item-head';
    const summary = document.createElement('p');
    summary.className = 'mailbox-summary';
    summary.textContent = record.summary || '加密交易留言';
    const reply = local.replies.find((item) => item.replyTo === record.id);
    if (reply) head.append(summary, badge(reply.status));
    else {
      const pending = document.createElement('span');
      pending.className = 'mailbox-badge badge-pending';
      pending.textContent = record.submittedAt ? '已打开 GitHub · 等待处理' : '待提交 GitHub';
      head.append(summary, pending);
    }
    const meta = document.createElement('div');
    meta.className = 'mailbox-meta';
    const time = document.createElement('time');
    time.dateTime = record.createdAt;
    time.textContent = formatTime(record.createdAt);
    meta.append(time);
    article.append(head, meta);
    sentList.append(article);
  }
}

function renderReplies(local) {
  replyList.replaceChildren();
  const replies = [...local.replies].sort((a, b) => String(b.processedAt).localeCompare(String(a.processedAt)));
  $('replyEmpty').hidden = replies.length > 0;
  for (const reply of replies) {
    const article = document.createElement('article');
    article.className = 'mailbox-item reply-item';
    const head = document.createElement('div');
    head.className = 'mailbox-item-head';
    const title = document.createElement('p');
    title.className = 'mailbox-reply-title';
    title.textContent = '每日任务回执';
    head.append(title, badge(reply.status));
    const text = document.createElement('p');
    text.className = 'mailbox-reply-text';
    text.textContent = reply.text;
    const meta = document.createElement('div');
    meta.className = 'mailbox-meta';
    const time = document.createElement('time');
    time.dateTime = reply.processedAt;
    time.textContent = formatTime(reply.processedAt);
    meta.append(time);
    const href = safeGithubHref(reply.url);
    if (href) {
      const a = document.createElement('a');
      a.href = href; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = '来源回执 ↗';
      meta.append(a);
    }
    article.append(head, text, meta);
    replyList.append(article);
  }
}

function render(local = loadLocal()) {
  renderSent(local);
  renderReplies(local);
}

async function refreshMailbox() {
  if (!config || !replyKey || refreshing || fatalEl.hidden === false) return;
  refreshing = true;
  $('refreshMailbox').disabled = true;
  setStatus('connecting', '正在同步回执…');
  try {
    // Receipts are read as encrypted static data on the same GitHub Pages origin.
    // This avoids GitHub's low unauthenticated API rate limit on the phone.
    const response = await fetch(`./mailbox-outbox.json?t=${Date.now()}`, {
      cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { Accept: 'application/json' },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const outbox = await response.json();
    if (!outbox || outbox.version !== 1 || !Array.isArray(outbox.messages)) throw new Error('invalid outbox');
    const local = loadLocal();
    const byId = new Map(local.replies.map((item) => [item.id, item]));
    for (const envelope of outbox.messages) {
      try {
        const payload = await decryptMailboxReply(replyKey, envelope);
        if (typeof payload.text !== 'string' || typeof payload.status !== 'string'
            || Number.isNaN(Date.parse(payload.processedAt))) continue;
        byId.set(payload.id, {
          id: payload.id, replyTo: payload.replyTo, status: payload.status,
          text: payload.text.slice(0, 2000), processedAt: new Date(payload.processedAt).toISOString(),
        });
      } catch {
        // Ciphertext for another key or invalid entry: do not show it as a receipt.
      }
    }
    local.replies = [...byId.values()].sort((a, b) => String(b.processedAt).localeCompare(String(a.processedAt))).slice(0, MAX_REPLIES);
    saveLocal(local);
    render(local);
    lastSync = Date.now();
    setStatus('live', '已同步 · 本地解密');
  } catch (error) {
    window.__lynxMailboxError = String(error?.message || error);
    render(loadLocal());
    setStatus('offline', '回执同步失败，稍后重试');
  } finally {
    refreshing = false;
    $('refreshMailbox').disabled = false;
  }
}

function setMode(mode) {
  const formMode = mode === 'form';
  $('tabForm').setAttribute('aria-selected', String(formMode));
  $('tabText').setAttribute('aria-selected', String(!formMode));
  $('tabForm').tabIndex = formMode ? 0 : -1;
  $('tabText').tabIndex = formMode ? -1 : 0;
  tradeForm.hidden = !formMode;
  textForm.hidden = formMode;
  draftEl.hidden = true;
  setNotice('', '');
}

function summarize(payload) {
  if (payload.kind === 'trade') {
    const trade = payload.trade;
    return `${trade.side === 'sell' ? '卖出' : '买入'} ${trade.symbol} ${trade.quantity}股 @ ${trade.price} · ${trade.tradeDate}`;
  }
  return `留言：${String(payload.text || '').replace(/\s+/g, ' ').slice(0, 100)}`;
}

async function encryptAndOffer(payload) {
  const envelope = await encryptMailboxMessage(config.publicKey, payload);
  const body = `${MESSAGE_MARKER}\n\`\`\`json\n${JSON.stringify(envelope)}\n\`\`\`\n`;
  const title = `${config.issueTitlePrefix} ${payload.id.slice(0, 8)}`;
  const query = new URLSearchParams({ labels: config.label, title, body });
  const submitUrl = githubIssueUrl(`issues/new?${query}`);
  const local = loadLocal();
  local.sent.unshift({
    id: payload.id, createdAt: payload.createdAt, summary: summarize(payload),
    submittedAt: null,
  });
  local.sent = local.sent.slice(0, MAX_SENT);
  saveLocal(local);
  currentDraftId = payload.id;
  submitLinkEl.href = submitUrl;
  draftEl.hidden = false;
  setNotice('ok', '已加密并保存在本机。请在 GitHub 页面确认提交。');
  render(local);
  draftEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function onTradeSubmit(event) {
  event.preventDefault();
  if (busy) return;
  setNotice('', '');
  const side = $('tradeSide').value === 'sell' ? 'sell' : 'buy';
  const symbol = $('tradeSymbol').value.trim();
  const quantity = Number($('tradeQuantity').value);
  const price = Number($('tradePrice').value);
  const tradeDate = $('tradeDate').value;
  const note = $('tradeNote').value.trim();
  if (!symbol) { setNotice('error', '请填写股票代码或完整名称。'); return; }
  if (!Number.isSafeInteger(quantity) || quantity <= 0) { setNotice('error', '成交数量必须是正整数。'); return; }
  if (!Number.isFinite(price) || price <= 0) { setNotice('error', '成交价必须大于 0。'); return; }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(tradeDate) || tradeDate > today) { setNotice('error', '请选择不晚于今天的交易日期。'); return; }
  const id = randomBase64url(16);
  const payload = {
    v: 1, id, createdAt: new Date().toISOString(), kind: 'trade',
    trade: { side, symbol, quantity, price, tradeDate, note },
  };
  busy = true;
  tradeForm.querySelector('button[type="submit"]').disabled = true;
  try { await encryptAndOffer(payload); }
  catch { setNotice('error', '本机加密失败，请刷新页面重试。'); }
  finally {
    busy = false;
    tradeForm.querySelector('button[type="submit"]').disabled = false;
  }
}

async function onTextSubmit(event) {
  event.preventDefault();
  if (busy) return;
  setNotice('', '');
  const text = $('messageText').value.trim();
  if (!text) { setNotice('error', '请先写一句交易留言。'); return; }
  if (text.length > 5000) { setNotice('error', '留言太长了（最多 5000 字），请精简后再发。'); return; }
  const id = randomBase64url(16);
  const payload = { v: 1, id, createdAt: new Date().toISOString(), kind: 'text', text };
  busy = true;
  textForm.querySelector('button[type="submit"]').disabled = true;
  try { await encryptAndOffer(payload); }
  catch { setNotice('error', '本机加密失败，请刷新页面重试。'); }
  finally {
    busy = false;
    textForm.querySelector('button[type="submit"]').disabled = false;
  }
}

async function start() {
  $('tabForm').addEventListener('click', () => setMode('form'));
  $('tabText').addEventListener('click', () => setMode('text'));
  submitLinkEl.addEventListener('click', () => {
    if (!currentDraftId) return;
    const local = loadLocal();
    const record = local.sent.find((item) => item.id === currentDraftId);
    if (record) {
      record.submittedAt = new Date().toISOString();
      saveLocal(local);
      render(local);
    }
  });
  tradeForm.addEventListener('submit', onTradeSubmit);
  textForm.addEventListener('submit', onTextSubmit);
  $('refreshMailbox').addEventListener('click', refreshMailbox);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && config && Date.now() - lastSync > 5000) refreshMailbox();
  });
  setInterval(() => { if (!document.hidden && config) refreshMailbox(); }, 10 * 60 * 1000);

  $('backLink').href = `./index.html${location.hash}`;
  today = shanghaiToday();
  $('tradeDate').value = today;
  $('tradeDate').max = today;

  const keyText = new URLSearchParams(location.hash.slice(1)).get('k');
  if (!keyText) { showFatal('链接不完整：缺少解密密钥。请使用保存好的完整书签或重新扫描二维码。'); return; }
  if (!window.isSecureContext || !crypto.subtle) { showFatal('浏览器没有提供本机加密环境，请通过 HTTPS 链接打开本页面。'); return; }
  try {
    const raw = fromBase64url(keyText);
    if (raw.length !== 32) throw new Error('length');
    replyKey = await deriveMailboxReplyKey(raw);
  } catch { showFatal('链接里的密钥不完整，请重新扫描二维码。'); return; }

  try {
    const response = await fetch(`./mailbox-config.json?t=${Date.now()}`, {
      cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { Accept: 'application/json' },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    config = await response.json();
    if (config.version !== 1 || !config.owner || !config.repo || !config.label || !config.publicKey?.n || !config.issueTitlePrefix) {
      throw new Error('config');
    }
  } catch {
    showFatal('留言箱配置读取失败，请稍后刷新重试。');
    return;
  }
  render(loadLocal());
  await refreshMailbox();
  window.__lynxMailboxReady = true;
}

start().catch(() => showFatal('页面初始化失败，请刷新重试。'));
