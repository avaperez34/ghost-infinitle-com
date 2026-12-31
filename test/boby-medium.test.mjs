import { test } from 'node:test'; import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { generateIdentity, canonical, signData } from '../crypto.js';
import { generatePrekeyBundle } from '../hybrid.js';
import { initiateSession, acceptSession, encryptSessionMessage, decryptSessionMessage } from '../session.js';
import { tokenFor, relayKey } from '../relay-client.js';
import { createRelay } from '../relay/relay.mjs';
const read = f => readFileSync(new URL('../' + f, import.meta.url), 'utf8');

// Boby caveat 1: peer on P-256 fallback device; initiator (X25519-capable) must
// generate P-256 ephemeral + ratchet keys matching the peer bundle curve.
test('P-256 fallback bundle: ephemeral + ratchet curves match peer, ping-pong works', async () => {
  const alice = await generateIdentity(), bob = await generateIdentity();
  const bobPre = await generatePrekeyBundle(bob, { curve: 'P-256' });
  assert.equal(bobPre.bundle.dhPub.crv, 'P-256');
  const aSess = await initiateSession(alice, bobPre.bundle);
  const e1 = await encryptSessionMessage(aSess, alice.fingerprint, 'hi p256 bob');
  assert.equal(e1.hello.ephPub.crv, 'P-256', 'ephemeral matches bundle curve');
  assert.equal(e1.header.dh.crv, 'P-256', 'alice ratchet key matches bundle curve');
  const { sess: bSess, inner } = await acceptSession(bob, bobPre, e1);
  assert.equal(inner.text, 'hi p256 bob');
  const r1 = await encryptSessionMessage(bSess, bob.fingerprint, 'hi alice');
  assert.equal(r1.header.dh.crv, 'P-256');
  assert.equal((await decryptSessionMessage(aSess, r1)).text, 'hi alice');
  const e2 = await encryptSessionMessage(aSess, alice.fingerprint, 'again');
  assert.equal(e2.header.dh.crv, 'P-256', 'post-ratchet alice key still matches peer curve');
  assert.equal((await decryptSessionMessage(bSess, e2)).text, 'again');
});

// Boby caveat 2: replayed hello must not roll back / replace a live session.
test('glare/replay rollback: duplicate + stale hello refused before session assign, live session intact', async () => {
  const alice = await generateIdentity(), bob = await generateIdentity();
  const bobPre = await generatePrekeyBundle(bob);
  const aSess = await initiateSession(alice, bobPre.bundle);
  const e1 = await encryptSessionMessage(aSess, alice.fingerprint, 'first');
  const { sess: bSess, inner } = await acceptSession(bob, bobPre, e1);
  const e2 = await encryptSessionMessage(aSess, alice.fingerprint, 'second');
  // Replay of the captured first envelope, as in a glare rollback attempt:
  await assert.rejects(
    () => acceptSession(bob, bobPre, structuredClone(e1), { seenIds: [inner.id] }),
    /duplicate.*replay/i);
  // Live session was not replaced/rolled back: next real message still decrypts.
  assert.equal((await decryptSessionMessage(bSess, e2)).text, 'second');
  // Stale hello (validly re-signed, 8 days old) refused on freshness:
  const core = { v: 3, type: 'ghost-hello', from: e1.hello.from, signPub: e1.hello.signPub,
    fingerprint: e1.hello.fingerprint, ephPub: e1.hello.ephPub, kemCt: e1.hello.kemCt,
    pq: e1.hello.pq, created: Date.now() - 8 * 24 * 3600 * 1000 };
  const stale = structuredClone(e1);
  stale.hello = { ...core, sig: await signData(alice, canonical(core)) };
  await assert.rejects(() => acceptSession(bob, bobPre, stale, { seenIds: [] }), /stale hello/i);
  // Future-dated hello refused too:
  const fcore = { ...core, created: Date.now() + 3600 * 1000 };
  const future = structuredClone(e1);
  future.hello = { ...fcore, sig: await signData(alice, canonical(fcore)) };
  await assert.rejects(() => acceptSession(bob, bobPre, future, { seenIds: [] }), /future|invalid/i);
});

// Boby caveat 3: signed session-reset hello replaces a session (either role),
// survives the relay allowlist, tampering/replay of it is refused.
test('session reset: signed reset hello replaces session via relay, replay refused', async () => {
  const alice = await generateIdentity(), bob = await generateIdentity();
  const bobPre = await generatePrekeyBundle(bob);
  const aSess = await initiateSession(alice, bobPre.bundle);
  const e1 = await encryptSessionMessage(aSess, alice.fingerprint, 'before reset');
  const { sess: bSess, inner } = await acceptSession(bob, bobPre, e1);
  // Alice deletes her session and re-initiates with reset flag:
  const aSess2 = await initiateSession(alice, bobPre.bundle, { reset: true });
  const eR = await encryptSessionMessage(aSess2, alice.fingerprint, 'after reset');
  assert.equal(eR.hello.reset, true);
  // Tampering with the signed reset flag breaks the hello signature:
  const tampered = structuredClone(eR); delete tampered.hello.reset;
  await assert.rejects(() => acceptSession(bob, bobPre, tampered, { seenIds: [inner.id] }), /signature/);
  // Relay allowlist must preserve reset (else signature/reset lost in transit):
  const srv = createRelay(); await new Promise(r => srv.listen(0, r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const tok = 'r'.repeat(32);
    const { nonce } = await (await fetch(base + '/v1/challenge?fp=' + encodeURIComponent(bob.fingerprint))).json();
    await fetch(base + '/v1/register', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ fp: bob.fingerprint, token: tok, identity: bob.publicJwk, signPub: bob.signPubJwk,
        nonce, sig: await signData(bob, `ghost-register|${bob.fingerprint}|${nonce}`) }) });
    const sr = await fetch(base + '/v1/send', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ to: bob.fingerprint, envelope: eR }) });
    assert.equal(sr.status, 200);
    const inbox = await (await fetch(base + '/v1/inbox?fp=' + encodeURIComponent(bob.fingerprint),
      { headers: { 'x-ghost-token': tok } })).json();
    const got = inbox.messages[0].envelope;
    assert.equal(got.hello.reset, true, 'relay preserves signed reset flag');
    const { sess: bSess2, inner: inner2 } = await acceptSession(bob, bobPre, got, { seenIds: [inner.id] });
    assert.equal(inner2.text, 'after reset');
    // Replay of the reset hello cannot roll the new session back:
    const eNext = await encryptSessionMessage(aSess2, alice.fingerprint, 'post-reset next');
    await assert.rejects(
      () => acceptSession(bob, bobPre, structuredClone(got), { seenIds: [inner.id, inner2.id] }),
      /duplicate.*replay/i);
    assert.equal((await decryptSessionMessage(bSess2, eNext)).text, 'post-reset next');
    const r1 = await encryptSessionMessage(bSess2, bob.fingerprint, 'reset works both ways');
    assert.equal((await decryptSessionMessage(aSess2, r1)).text, 'reset works both ways');
    assert.ok(bSess !== bSess2);
  } finally { srv.close(); }
});

// Boby caveat 6a: per-relay tokens.
test('per-relay token: distinct per relay, stable per relay, legacy migrates once', () => {
  const st = {};
  const a1 = tokenFor(st, 'https://relay-a.example.com/');
  const a2 = tokenFor(st, 'https://relay-a.example.com');
  const b = tokenFor(st, 'https://relay-b.example.com');
  assert.equal(a1, a2); assert.notEqual(a1, b);
  assert.ok(a1.length >= 32 && b.length >= 32);
  const legacy = { relayToken: 'L'.repeat(64) };
  assert.equal(tokenFor(legacy, 'https://one.example'), 'L'.repeat(64), 'legacy token keeps existing mailbox');
  assert.notEqual(tokenFor(legacy, 'https://two.example'), 'L'.repeat(64), 'second relay gets a fresh token');
  assert.equal(relayKey(' HTTPS://Relay-A.Example.com// '), 'https://relay-a.example.com');
});

// Boby caveats 5+6b/c/d: banner, preview honesty, SW precache, esc(dir), passphrase, docs.
test('static guards: beta banner, preview not live, SW precache, esc m.dir, docs not stale', () => {
  const index = read('index.html'), app = read('app.js'), sw = read('sw.js'), preview = read('preview.html');
  assert.match(index, /Private beta — unaudited crypto/);
  assert.match(index, /not claimed safer than Signal/);
  assert.match(index, /id="resetSessionBtn"/);
  assert.match(index, /ONE reusable signed prekey \(not one-time prekeys\)/);
  assert.doesNotMatch(preview, /Ghost is live/);
  assert.match(preview, /[Pp]review[^<]*(mock|not live)/);
  for (const f of ['hybrid.js', 'session.js', 'ratchet.js']) assert.ok(sw.includes(`'${f}'`), 'SW precaches ' + f);
  assert.match(app, /esc\(m\.dir==='out'\?'out':'in'\)/);
  assert.match(app, /MIN_PASSPHRASE=12/);
  const readme = read('README.md'), security = read('SECURITY.md'), privacy = read('docs/PRIVACY.md');
  for (const doc of [readme, security, privacy]) {
    assert.doesNotMatch(doc, /9\/9/);
    assert.doesNotMatch(doc, /not yet wired into app UI|app still v1|no Double Ratchet\/forward secrecy yet/);
    assert.match(doc, /unaudited/i);
    assert.match(doc, /not claimed safer\s+than Signal|does not claim to be safer than Signal|No safer-than-Signal claim/);
  }
  assert.match(readme, /reusable.*prekey|prekey.*reused/i);
  assert.match(readme, /[Gg]roup.*(prototype|not.*usable|no group messaging)/s);
});
