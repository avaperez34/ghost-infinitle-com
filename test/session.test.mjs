import { test } from 'node:test'; import assert from 'node:assert';
import { generateIdentity } from '../crypto.js';
import { generatePrekeyBundle, verifyBundle, hybridInitiate } from '../hybrid.js';
import { initiateSession, acceptSession, encryptSessionMessage, decryptSessionMessage } from '../session.js';
import { createRelay } from '../relay/relay.mjs';

async function pair() {
  const alice = await generateIdentity(), bob = await generateIdentity();
  const bobPre = await generatePrekeyBundle(bob);
  const aSess = await initiateSession(alice, bobPre.bundle);
  return { alice, bob, bobPre, aSess };
}
test('signed bundle + session ping-pong with identity-bound AAD', async () => {
  const { alice, bob, bobPre, aSess } = await pair();
  const e1 = await encryptSessionMessage(aSess, alice.fingerprint, 'hello bob', 60);
  assert.ok(e1.hello?.sig, 'first envelope carries signed hello');
  const { sess: bSess, inner } = await acceptSession(bob, bobPre, e1);
  assert.equal(inner.text, 'hello bob'); assert.equal(inner.ttl, 60);
  const e2 = await encryptSessionMessage(aSess, alice.fingerprint, 'second');
  assert.equal(e2.hello, undefined);
  assert.equal((await decryptSessionMessage(bSess, e2)).text, 'second');
  const r1 = await encryptSessionMessage(bSess, bob.fingerprint, 'hi alice');
  assert.equal((await decryptSessionMessage(aSess, r1)).text, 'hi alice');
});
test('forged/swapped prekey bundle rejected', async () => {
  const { alice, bobPre } = await pair();
  const mallory = await generateIdentity();
  const mPre = await generatePrekeyBundle(mallory);
  const swapped = { ...bobPre.bundle, dhPub: mPre.bundle.dhPub }; // MITM prekey swap
  await assert.rejects(() => verifyBundle(swapped), /signature/);
  await assert.rejects(() => initiateSession(alice, swapped));
  const unsigned = { ...bobPre.bundle }; delete unsigned.sig;
  await assert.rejects(() => verifyBundle(unsigned), /unsigned/);
  const relabelled = { ...mPre.bundle, fingerprint: bobPre.bundle.fingerprint };
  await assert.rejects(() => verifyBundle(relabelled), /mismatch|signature/);
});
test('forged hello / wrong recipient / AAD tamper rejected, session not desynced', async () => {
  const { alice, bob, bobPre, aSess } = await pair();
  const e1 = await encryptSessionMessage(aSess, alice.fingerprint, 'real');
  const forgedHello = structuredClone(e1); forgedHello.hello.ephPub = (await generatePrekeyBundle(await generateIdentity())).bundle.dhPub;
  await assert.rejects(() => acceptSession(bob, bobPre, forgedHello), /signature/);
  const wrongTo = { ...e1, toFp: alice.fingerprint };
  await assert.rejects(() => acceptSession(bob, bobPre, wrongTo), /not addressed/);
  const { sess: bSess } = await acceptSession(bob, bobPre, e1);
  const e2 = await encryptSessionMessage(aSess, alice.fingerprint, 'next');
  const badAad = { ...bSess, aad: bSess.aad.replace('ghost-v3', 'ghost-vX'), ratchet: structuredClone(bSess.ratchet) };
  await assert.rejects(() => decryptSessionMessage(badAad, e2));
  assert.equal((await decryptSessionMessage(bSess, e2)).text, 'next'); // clone-and-commit intact
});
test('relay carries ratchet+hello, strips smuggled plaintext', async () => {
  const { alice, bob, bobPre, aSess } = await pair();
  const srv = createRelay(); await new Promise(r => srv.listen(0, r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const tok = 't'.repeat(32);
    const { signData } = await import('../crypto.js');
    const { nonce } = await (await fetch(base + '/v1/challenge?fp=' + encodeURIComponent(bob.fingerprint))).json();
    const rr = await fetch(base + '/v1/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ fp: bob.fingerprint, token: tok, identity: bob.publicJwk, signPub: bob.signPubJwk, nonce, sig: await signData(bob, `ghost-register|${bob.fingerprint}|${nonce}`) }) });
    assert.equal(rr.status, 200);
    const env = await encryptSessionMessage(aSess, alice.fingerprint, 'via relay');
    env.plaintext = 'SMUGGLED'; env.hello.plaintext = 'SMUGGLED2';
    const r = await fetch(base + '/v1/send', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ to: bob.fingerprint, envelope: env }) });
    assert.equal(r.status, 200);
    const inbox = await (await fetch(base + '/v1/inbox?fp=' + encodeURIComponent(bob.fingerprint), { headers: { 'x-ghost-token': tok } })).json();
    const got = inbox.messages[0].envelope;
    assert.equal(got.plaintext, undefined); assert.equal(got.hello.plaintext, undefined);
    const { inner } = await acceptSession(bob, bobPre, got);
    assert.equal(inner.text, 'via relay');
  } finally { srv.close(); }
});

test('attacker re-signed bundle claiming victim identity rejected (signPub bound in fingerprint)', async () => {
  const { alice, bob, bobPre } = await pair();
  const mallory = await generateIdentity();
  const mPre = await generatePrekeyBundle(mallory);
  // Mallory copies Bob identity+fingerprint, own signPub/prekeys, re-signs with own key
  const { canonical, signData } = await import('../crypto.js');
  const core = { v:3, type:'ghost-prekey-bundle', identity:bob.publicJwk, signPub:mallory.signPubJwk,
    fingerprint:bob.fingerprint, dhPub:mPre.bundle.dhPub, mlkemPub:mPre.bundle.mlkemPub, pq:mPre.bundle.pq,
    created:Date.now(), expires:Date.now()+86400000 };
  const forged = { ...core, sig: await signData(mallory, canonical(core)) };
  await assert.rejects(() => verifyBundle(forged), /mismatch/);
  await assert.rejects(() => initiateSession(alice, forged));
  const pqLie = { ...bobPre.bundle, mlkemPub: null, pq: true };
  await assert.rejects(() => verifyBundle(pqLie), /signature|inconsistency/);
});
test('glare resolution deterministic', async () => {
  const { glareWinner } = await import('../session.js');
  assert.equal(glareWinner('aaaa','bbbb'), 'me'); assert.equal(glareWinner('bbbb','aaaa'), 'peer');
});
