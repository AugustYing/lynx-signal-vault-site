(() => {
  'use strict';

  const feedEl = document.getElementById('feed');
  const emptyEl = document.getElementById('empty');
  const fatalEl = document.getElementById('fatal');
  const fatalTextEl = document.getElementById('fatalText');
  const statusEl = document.getElementById('status');
  const statusTextEl = document.getElementById('statusText');
  const mailboxLink = document.getElementById('mailboxLink');

  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const REFRESH_MS = 30000;
  const RETRY_MS = 5000;

  let key = null;
  let timer = 0;
  let inFlight = false;
  let failures = 0;
  let fatal = false;
  let firstSuccess = false;
  let renderedSignature = '';

  function setStatus(kind, text) {
    statusEl.dataset.kind = kind;
    statusTextEl.textContent = text;
  }

  function showFatal(message) {
    fatal = true;
    clearTimeout(timer);
    fatalTextEl.textContent = message;
    fatalEl.hidden = false;
    emptyEl.hidden = true;
    setStatus('offline', '无法打开');
  }

  function fromBase64url(value) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) {
      throw new Error('invalid base64url');
    }
    const padding = '='.repeat((4 - (value.length % 4)) % 4);
    const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + padding);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  async function decryptEnvelope(envelope) {
    if (!envelope || envelope.v !== 1) throw new Error('invalid envelope');
    if (typeof envelope.id !== 'string' || !/^[A-Za-z0-9_-]{16,64}$/.test(envelope.id)) {
      throw new Error('invalid message id');
    }
    const iv = fromBase64url(envelope.iv);
    const ciphertext = fromBase64url(envelope.ct);
    if (iv.length !== 12 || ciphertext.length < 17) throw new Error('invalid encrypted fields');

    const additionalData = encoder.encode(`lynx-signal-vault:v1:${envelope.id}`);
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData, tagLength: 128 },
      key,
      ciphertext,
    );
    const payload = JSON.parse(decoder.decode(plaintext));
    if (!payload || typeof payload !== 'object' || typeof payload.date !== 'string') {
      throw new Error('invalid payload');
    }
    return payload;
  }

  function formatNumber(value, digits = 4) {
    if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
    return value.toLocaleString('zh-CN', { maximumFractionDigits: digits });
  }

  function shortDate(value) {
    return typeof value === 'string' ? value.replaceAll('-', '.') : '—';
  }

  function makeSignalItem(advice, side) {
    const li = document.createElement('li');
    li.className = 'signal-item';

    const primary = document.createElement('div');
    primary.className = 'signal-primary';
    const symbol = document.createElement('span');
    symbol.className = 'signal-symbol';
    symbol.textContent = advice.symbol || '—';
    primary.append(symbol);

    const reason = document.createElement('span');
    reason.className = 'signal-reason';
    reason.textContent = advice.reason === 'strategy_entry' ? '策略入场' : (advice.reason || (side === 'entry' ? 'entry' : 'exit'));
    primary.append(reason);

    const facts = document.createElement('div');
    facts.className = 'signal-facts';
    const fact = (label, value) => {
      const item = document.createElement('span');
      const small = document.createElement('small');
      small.textContent = label;
      const strong = document.createElement('b');
      strong.textContent = value;
      item.append(small, strong);
      facts.append(item);
    };
    fact('数量', formatNumber(advice.quantity, 0));
    fact('参考价', formatNumber(advice.reference_price, 4));
    fact('执行日', shortDate(advice.execution_date));

    li.append(primary, facts);
    return li;
  }

  function makeSignalDay(payload) {
    const entries = Array.isArray(payload.buys) ? payload.buys : [];
    const exits = Array.isArray(payload.sells) ? payload.sells : [];

    const article = document.createElement('article');
    article.className = 'message signal-day';

    const head = document.createElement('header');
    head.className = 'signal-head';
    const date = document.createElement('time');
    date.dateTime = payload.date;
    date.className = 'signal-date';
    date.textContent = payload.date;
    const counts = document.createElement('span');
    counts.className = 'signal-counts';
    counts.textContent = `entry ${entries.length} · exit ${exits.length}`;
    head.append(date, counts);
    article.append(head);

    const group = (title, items, side) => {
      if (!items.length) return;
      const section = document.createElement('section');
      section.className = `signal-group signal-${side}`;
      const heading = document.createElement('h2');
      heading.textContent = title;
      const list = document.createElement('ul');
      list.className = 'signal-list';
      for (const item of items) list.append(makeSignalItem(item, side));
      section.append(heading, list);
      article.append(section);
    };
    group('Entry · 入场', entries, 'entry');
    group('Exit · 退出', exits, 'exit');

    if (!entries.length && !exits.length) {
      const note = document.createElement('p');
      note.className = 'signal-empty-note';
      note.textContent = '这天的信号记录为空。';
      article.append(note);
    }
    return article;
  }

  function makeBrokenDay() {
    const article = document.createElement('article');
    article.className = 'message message-error';
    const body = document.createElement('p');
    body.className = 'message-text';
    body.textContent = '有一条记录无法解密，可能密钥不匹配或内容被改动过。';
    article.append(body);
    return article;
  }

  async function refresh() {
    if (fatal || inFlight || document.hidden) return;
    inFlight = true;
    try {
      const response = await fetch(`./feed.json?t=${Date.now()}`, {
        method: 'GET',
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        headers: { Accept: 'application/json' },
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const feed = await response.json();
      if (!feed || !Array.isArray(feed.messages)) throw new Error('invalid feed');

      const signature = `${feed.updatedAt || ''}|${feed.messages.map((m) => `${m.id}:${m.iv}:${m.ct}`).join(',')}`;
      if (signature !== renderedSignature) {
        const decoded = [];
        let broken = 0;
        for (const envelope of feed.messages) {
          try {
            const payload = await decryptEnvelope(envelope);
            decoded.push(payload);
          } catch {
            broken += 1;
          }
        }
        decoded.sort((a, b) => String(b.date).localeCompare(String(a.date)));
        feedEl.replaceChildren();
        for (const payload of decoded) feedEl.append(makeSignalDay(payload));
        for (let i = 0; i < broken; i += 1) feedEl.append(makeBrokenDay());
        renderedSignature = signature;
        document.title = decoded.length ? `信号箱 (${decoded.length})` : '加密信号箱';
      }
      emptyEl.hidden = feedEl.children.length > 0;
      if (!firstSuccess) firstSuccess = true;
      failures = 0;
      setStatus('live', '已同步 · 本地解密');
    } catch {
      failures += 1;
      setStatus('offline', '同步失败，自动重试中');
    } finally {
      inFlight = false;
      if (!fatal && !document.hidden) {
        clearTimeout(timer);
        timer = setTimeout(refresh, failures > 0 ? Math.min(60000, RETRY_MS * 2 ** (failures - 1)) : REFRESH_MS);
      }
    }
  }

  async function start() {
    const params = new URLSearchParams(location.hash.slice(1));
    const keyText = params.get('k');
    if (!keyText) {
      showFatal('链接不完整：缺少解密密钥。请使用保存好的完整书签或重新扫描二维码。');
      return;
    }
    if (!window.isSecureContext || !crypto.subtle) {
      showFatal('浏览器没有提供本地解密环境，请通过 HTTPS 链接打开本页面。');
      return;
    }
    let rawKey;
    try {
      rawKey = fromBase64url(keyText);
    } catch {
      rawKey = null;
    }
    if (!rawKey || rawKey.length !== 32) {
      showFatal('链接里的解密密钥不完整，请重新扫描二维码。');
      return;
    }
    try {
      key = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']);
    } catch {
      showFatal('浏览器无法使用解密密钥，请更新浏览器后重试。');
      return;
    }
    mailboxLink.href = `./mailbox.html${location.hash}`;
    emptyEl.hidden = true;
    setStatus('connecting', '正在同步…');
    await refresh();
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && key && !fatal && !inFlight) {
      clearTimeout(timer);
      refresh();
    }
  });
  window.addEventListener('online', () => {
    if (!document.hidden && key && !fatal && !inFlight) {
      clearTimeout(timer);
      refresh();
    }
  });

  start().catch(() => showFatal('页面初始化失败，请刷新重试。'));
})();
