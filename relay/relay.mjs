// Ghost relay — ciphertext only. Stores/forwards encrypted envelopes; cannot read messages.
// No dependencies (Node >=18). Mailbox auth: recipient registers a secret token (only its SHA-256 hash is kept);
// polling/blocking requires the token. Sending needs no account (envelope itself is E2E ciphertext).
import http from 'node:http';
import { createHash, randomUUID, timingSafeEqual, createPublicKey, verify as cryptoVerify, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const MAX_BODY = 256 * 1024;          // envelope size cap
const MAX_QUEUE = 500;                // per mailbox
const TTL_MS = 7 * 24 * 3600 * 1000;  // undelivered ciphertext deleted after 7 days
const RATE = { windowMs: 60_000, max: 60 }; // per IP per minute (sends)
const DB_FILE = process.env.GHOST_RELAY_DB || '';
let db = { mailboxes: {}, reports: [] }; // fp -> {tokenHash, queue:[], blocked:[], pushSub:null}
if (DB_FILE && existsSync(DB_FILE)) { try { db = JSON.parse(readFileSync(DB_FILE, 'utf8')); } catch {} }
const save = () => { if (DB_FILE) writeFileSync(DB_FILE, JSON.stringify(db)); };
const hash = s => createHash('sha256').update(String(s)).digest('hex');
const fpOk = fp => typeof fp === 'string' && /^[0-9a-f ]{16,200}$/i.test(fp);
const hits = new Map();
function rateLimited(ip, max = RATE.max) {
  const now = Date.now();
  if (hits.size > 10000) for (const [k, v] of hits) if (!v.length || now - v[v.length-1] > RATE.windowMs) hits.delete(k);
  const arr = (hits.get(ip) || []).filter(t => now - t < RATE.windowMs);
  arr.push(now); hits.set(ip, arr); return arr.length > max;
}
function auth(req, fp) {
  const box = db.mailboxes[fp]; if (!box) return false;
  const tok = req.headers['x-ghost-token'] || '';
  const a = Buffer.from(hash(tok)), b = Buffer.from(box.tokenHash);
  return a.length === b.length && timingSafeEqual(a, b);
}
const json = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type,x-ghost-token', 'access-control-allow-methods': 'GET,POST,OPTIONS' }); res.end(JSON.stringify(obj)); };
function body(req) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > MAX_BODY) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || '{}')); } catch { reject(new Error('bad json')); } });
  });
}
const purge = box => { const now = Date.now(); box.queue = box.queue.filter(m => now - m.at < TTL_MS); };
const challenges = new Map(); // fp -> {nonce, exp}
const fpOf = (id, sign) => { const h = createHash('sha256').update(`${id.crv}.${id.x}.${id.y||''}|${sign.crv}.${sign.x}.${sign.y||''}`).digest('hex');
  return h.match(/.{4}/g).join(' '); };
function verifySig(signPub, text, sigB64) {
  try { const key = createPublicKey({ key: signPub, format: 'jwk' });
    const sig = Buffer.from(sigB64, 'base64');
    return signPub.crv === 'Ed25519' ? cryptoVerify(null, Buffer.from(text), key, sig)
      : cryptoVerify('sha256', Buffer.from(text), { key, dsaEncoding: 'ieee-p1363' }, sig);
  } catch { return false; }
}

export function createRelay() {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    if (req.method === 'OPTIONS') return json(res, 204, {});
    try {
      if (rateLimited((req.socket.remoteAddress||'?') + url.pathname, url.pathname === '/v1/send' ? 60 : 120)) return json(res, 429, { error: 'rate limited' });
      if (url.pathname === '/health') return json(res, 200, { ok: true, service: 'ghost-relay', ciphertextOnly: true });
      if (url.pathname === '/v1/vapid-public-key') return json(res, 200, { key: process.env.VAPID_PUBLIC_KEY || null });
      if (req.method === 'GET' && url.pathname === '/v1/challenge') {
        const fp = url.searchParams.get('fp');
        if (!fpOk(fp)) return json(res, 400, { error: 'fp required' });
        const nonce = randomBytes(24).toString('hex');
        challenges.set(fp, { nonce, exp: Date.now() + 300000 });
        return json(res, 200, { nonce });
      }
      if (req.method === 'POST' && url.pathname === '/v1/register') {
        const { fp, token, identity, signPub, nonce, sig } = await body(req);
        if (!fpOk(fp) || typeof token !== 'string' || token.length < 24) return json(res, 400, { error: 'fp + token(24+) required' });
        const ch = challenges.get(fp);
        if (!identity?.x || !signPub?.x || !ch || ch.nonce !== nonce || Date.now() > ch.exp
            || fpOf(identity, signPub) !== fp || !verifySig(signPub, `ghost-register|${fp}|${nonce}`, sig || ''))
          return json(res, 401, { error: 'proof of identity ownership required (signed challenge)' });
        challenges.delete(fp);
        if (db.mailboxes[fp] && db.mailboxes[fp].tokenHash !== hash(token)) return json(res, 409, { error: 'mailbox exists with different token' });
        db.mailboxes[fp] ||= { tokenHash: hash(token), queue: [], blocked: [], pushSub: null };
        save(); return json(res, 200, { ok: true });
      }
      if (req.method === 'POST' && url.pathname === '/v1/send') {
        const { to, envelope } = await body(req);
        const b64ok = (v, max) => typeof v === 'string' && v.length <= max && /^[A-Za-z0-9+/=_-]+$/.test(v);
        const pubOk = f => f && ((f.kty === 'OKP' && f.crv === 'X25519' && b64ok(f.x, 64)) || (f.kty === 'EC' && f.crv === 'P-256' && b64ok(f.x, 64) && b64ok(f.y, 64)));
        const pubClean = f => f.crv === 'X25519' ? { kty: 'OKP', crv: 'X25519', x: f.x } : { kty: 'EC', crv: 'P-256', x: f.x, y: f.y };
        let clean = null;
        if (envelope?.type === 'ghost-msg' && envelope.v === 1 && b64ok(envelope.ct, 200000) && b64ok(envelope.iv, 64) && fpOk(envelope.fromFp) && pubOk(envelope.from))
          clean = { v: 1, type: 'ghost-msg', from: pubClean(envelope.from), fromSignPub: envelope.fromSignPub && ((envelope.fromSignPub.crv==='Ed25519'&&b64ok(envelope.fromSignPub.x,64))||(envelope.fromSignPub.crv==='P-256'&&b64ok(envelope.fromSignPub.x,64)&&b64ok(envelope.fromSignPub.y,64))) ? (envelope.fromSignPub.crv==='Ed25519'?{kty:'OKP',crv:'Ed25519',x:envelope.fromSignPub.x}:{kty:'EC',crv:'P-256',x:envelope.fromSignPub.x,y:envelope.fromSignPub.y}) : null, fromFp: envelope.fromFp, iv: envelope.iv, ct: envelope.ct };
        else if (envelope?.type === 'ghost-ratchet' && envelope.v === 2 && b64ok(envelope.ct, 200000) && b64ok(envelope.iv, 64)
            && envelope.header && pubOk(envelope.header.dh) && Number.isInteger(envelope.header.pn) && Number.isInteger(envelope.header.n)
            && envelope.header.pn >= 0 && envelope.header.n >= 0 && envelope.header.pn < 1e9 && envelope.header.n < 1e9 && fpOk(envelope.fromFp) && fpOk(envelope.toFp)) {
          clean = { v: 2, type: 'ghost-ratchet', header: { dh: pubClean(envelope.header.dh), pn: envelope.header.pn, n: envelope.header.n }, fromFp: envelope.fromFp, toFp: envelope.toFp, iv: envelope.iv, ct: envelope.ct };
          const h = envelope.hello; // signed hello on first message only; strict allowlist, no plaintext fields survive
          const signOk = f => f && ((f.kty === 'OKP' && f.crv === 'Ed25519' && b64ok(f.x, 64)) || (f.kty === 'EC' && f.crv === 'P-256' && b64ok(f.x, 64) && b64ok(f.y, 64)));
          const signClean = f => f.crv === 'Ed25519' ? { kty: 'OKP', crv: 'Ed25519', x: f.x } : { kty: 'EC', crv: 'P-256', x: f.x, y: f.y };
          if (h !== undefined) {
            if (h?.v === 3 && h.type === 'ghost-hello' && pubOk(h.from) && signOk(h.signPub) && pubOk(h.ephPub)
                && fpOk(h.fingerprint) && b64ok(h.sig, 200) && (h.kemCt === null || b64ok(h.kemCt, 4000))
                && typeof h.pq === 'boolean' && Number.isFinite(h.created)
                && (h.reset === undefined || h.reset === true))
              clean.hello = { v: 3, type: 'ghost-hello', from: pubClean(h.from), signPub: signClean(h.signPub), fingerprint: h.fingerprint, ephPub: pubClean(h.ephPub), kemCt: h.kemCt, pq: h.pq, created: h.created, sig: h.sig, ...(h.reset ? { reset: true } : {}) };
            else clean = null;
          }
        }
        if (!fpOk(to) || !clean || (clean.toFp && clean.toFp !== to))
          return json(res, 400, { error: 'to + valid ghost ciphertext envelope required' }); // allowlist: extra/plaintext fields stripped
        const box = db.mailboxes[to];
        if (!box) return json(res, 404, { error: 'mailbox not registered' });
        purge(box);
        if (box.blocked.includes(envelope.fromFp)) return json(res, 200, { ok: true, delivered: true, id: randomUUID() }); // true silent drop: blocked sender cannot tell
        if (box.queue.length >= MAX_QUEUE) return json(res, 507, { error: 'mailbox full' });
        const id = randomUUID();
        box.queue.push({ id, at: Date.now(), envelope: clean }); save();
        if (box.pushSub) import('./push.mjs').then(p => p.sendTickle(box.pushSub).catch(() => {})).catch(() => {});
        return json(res, 200, { ok: true, delivered: true, id });
      }
      if (req.method === 'GET' && url.pathname === '/v1/inbox') {
        const fp = url.searchParams.get('fp') || '';
        if (!auth(req, fp)) return json(res, 401, { error: 'bad token' });
        const box = db.mailboxes[fp]; purge(box);
        const msgs = box.queue; box.queue = []; save(); // fetch-and-delete: relay keeps nothing after delivery
        return json(res, 200, { ok: true, messages: msgs });
      }
      if (req.method === 'POST' && (url.pathname === '/v1/block' || url.pathname === '/v1/unblock')) {
        const { fp, target } = await body(req);
        if (!auth(req, fp) || !fpOk(target)) return json(res, 401, { error: 'bad token/target' });
        const box = db.mailboxes[fp];
        box.blocked = url.pathname.endsWith('unblock') ? box.blocked.filter(x => x !== target) : [...new Set([...box.blocked, target])];
        if (box.blocked.length > 1000) box.blocked = box.blocked.slice(-1000);
        if (!url.pathname.endsWith('unblock')) box.queue = box.queue.filter(m => m.envelope.fromFp !== target); save();
        return json(res, 200, { ok: true, blocked: box.blocked });
      }
      if (req.method === 'POST' && url.pathname === '/v1/report') {
        // Report carries NO plaintext by design: reporter may voluntarily attach a decrypted copy client-side only if they choose (not accepted here).
        const { fp, target, reason } = await body(req);
        if (!auth(req, fp) || !fpOk(target)) return json(res, 401, { error: 'bad token/target' });
        if (db.reports.length > 10000) db.reports = db.reports.slice(-10000);
        db.reports.push({ id: randomUUID(), at: Date.now(), reporter: fp, target, reason: String(reason || '').slice(0, 200), status: 'open' });
        save(); return json(res, 200, { ok: true, note: 'Relay cannot read messages; report recorded for operator review of metadata/abuse patterns.' });
      }
      if (req.method === 'POST' && url.pathname === '/v1/push-subscribe') {
        const { fp, subscription } = await body(req);
        let ep; try { ep = new URL(subscription?.endpoint); } catch { return json(res, 400, { error: 'bad endpoint' }); }
        const pushHosts = /(^|\.)(googleapis\.com|mozilla\.com|push\.apple\.com|windows\.com|notify\.windows\.com)$/;
        if (!auth(req, fp) || ep.protocol !== 'https:' || !pushHosts.test(ep.hostname)) return json(res, 400, { error: 'push endpoint must be https on a known push service' });
        db.mailboxes[fp].pushSub = { endpoint: String(subscription.endpoint).slice(0, 500) }; save();
        return json(res, 200, { ok: true });
      }
      return json(res, 404, { error: 'not found' });
    } catch (e) { return json(res, e.message === 'too large' ? 413 : 400, { error: e.message }); }
  });
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const port = process.env.PORT || 8787;
  createRelay().listen(port, () => console.log(`ghost-relay ciphertext-only on :${port}`));
}
