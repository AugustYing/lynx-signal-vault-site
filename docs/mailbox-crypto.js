// Shared by the phone page (browser WebCrypto) and the daily worker (Node 22).
// Phone -> PC messages use a hybrid RSA-OAEP-256 + AES-256-GCM envelope.
// PC -> phone receipts use AES-256-GCM with a key derived from the existing
// private inbox link key; no GitHub write token is ever stored in this page.

export const MESSAGE_ALG = 'RSA-OAEP-256+A256GCM';
export const REPLY_KDF_INFO = 'lynx-mailbox:v1:reply';
const PADDING_BLOCK = 256;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function toBase64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64url(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('invalid base64url');
  }
  const padding = '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + padding);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function randomBase64url(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return toBase64url(bytes);
}

function padJson(value) {
  const bytes = encoder.encode(JSON.stringify(value));
  const padded = new Uint8Array(bytes.length + PADDING_BLOCK - (bytes.length % PADDING_BLOCK));
  padded.set(bytes);
  padded.fill(0x20, bytes.length);
  return padded;
}

function importRsaPublic(jwk) {
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'RSA', alg: 'RSA-OAEP-256', ext: true, n: jwk.n, e: jwk.e },
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt'],
  );
}

function importRsaPrivate(jwk) {
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'RSA', alg: 'RSA-OAEP-256', ext: true, n: jwk.n, e: jwk.e, d: jwk.d, p: jwk.p, q: jwk.q, dp: jwk.dp, dq: jwk.dq, qi: jwk.qi },
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt'],
  );
}

function validMessageId(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(value);
}

export async function encryptMailboxMessage(publicKey, payload) {
  if (!validMessageId(payload?.id)) throw new Error('留言编号格式不对');
  if (payload.v !== 1) throw new Error('留言版本不支持');
  const id = payload.id;
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const contentKeyBytes = new Uint8Array(32);
  crypto.getRandomValues(contentKeyBytes);
  const contentKey = await crypto.subtle.importKey('raw', contentKeyBytes, 'AES-GCM', false, ['encrypt']);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(`lynx-mailbox:v1:message:${id}`), tagLength: 128 },
    contentKey,
    padJson(payload),
  );
  const wrappedKey = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, await importRsaPublic(publicKey), contentKeyBytes);
  return {
    v: 1,
    alg: MESSAGE_ALG,
    id,
    iv: toBase64url(iv),
    ek: toBase64url(new Uint8Array(wrappedKey)),
    ct: toBase64url(new Uint8Array(encrypted)),
  };
}

export async function decryptMailboxMessage(privateKey, envelope) {
  if (!envelope || envelope.v !== 1 || envelope.alg !== MESSAGE_ALG || !validMessageId(envelope.id)) {
    throw new Error('留言信封格式不对');
  }
  const iv = fromBase64url(envelope.iv);
  const wrappedKey = fromBase64url(envelope.ek);
  const ciphertext = fromBase64url(envelope.ct);
  if (iv.length !== 12 || wrappedKey.length !== 256 || ciphertext.length < 33) {
    throw new Error('留言信封长度不对');
  }
  const rawKey = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, await importRsaPrivate(privateKey), wrappedKey);
  const contentKey = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
  const padded = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(`lynx-mailbox:v1:message:${envelope.id}`), tagLength: 128 },
    contentKey,
    ciphertext,
  );
  const payload = JSON.parse(decoder.decode(padded));
  if (!payload || payload.v !== 1 || payload.id !== envelope.id) throw new Error('留言编号不一致');
  return payload;
}

export async function deriveMailboxReplyKey(inboxKeyBytes) {
  if (!(inboxKeyBytes instanceof Uint8Array) || inboxKeyBytes.length !== 32) throw new Error('链接密钥长度不对');
  const base = await crypto.subtle.importKey('raw', inboxKeyBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: encoder.encode(REPLY_KDF_INFO) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptMailboxReply(replyKey, payload) {
  if (!validMessageId(payload?.id) || !validMessageId(payload?.replyTo)) throw new Error('回执编号格式不对');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(`lynx-mailbox:v1:reply:${payload.id}:${payload.replyTo}`), tagLength: 128 },
    replyKey,
    padJson(payload),
  );
  return {
    v: 1,
    kind: 'reply',
    id: payload.id,
    replyTo: payload.replyTo,
    iv: toBase64url(iv),
    ct: toBase64url(new Uint8Array(encrypted)),
  };
}

export async function decryptMailboxReply(replyKey, envelope) {
  if (!envelope || envelope.v !== 1 || envelope.kind !== 'reply' || !validMessageId(envelope.id) || !validMessageId(envelope.replyTo)) {
    throw new Error('回执信封格式不对');
  }
  const iv = fromBase64url(envelope.iv);
  const ciphertext = fromBase64url(envelope.ct);
  if (iv.length !== 12 || ciphertext.length < 33) throw new Error('回执信封长度不对');
  const padded = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(`lynx-mailbox:v1:reply:${envelope.id}:${envelope.replyTo}`), tagLength: 128 },
    replyKey,
    ciphertext,
  );
  const payload = JSON.parse(decoder.decode(padded));
  if (!payload || payload.id !== envelope.id || payload.replyTo !== envelope.replyTo) throw new Error('回执编号不一致');
  return payload;
}
