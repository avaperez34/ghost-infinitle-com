import { test, before, after } from 'node:test'; import assert from 'node:assert';
import { createRelay } from '../relay/relay.mjs';
import { vapidJwt } from '../relay/push.mjs';
import { createECDH, createVerify } from 'node:crypto';
import * as G from '../crypto.js';
let srv, base;
before(async () => { srv = createRelay(); await new Promise(r => srv.listen(0, r)); base = `http://127.0.0.1:${srv.address().port}`; });
after(() => srv.close());
const post = async (p, body, token) => { const r = await fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { 'x-ghost-token': token } : {}) }, body: JSON.stringify(body) }); return { s: r.status, j: await r.json() }; };

test('relay: register, ciphertext delivery, auth, fetch-delete, block, report', async () => {
  const a = await G.generateIdentity(), b = await G.generateIdentity();
  const tok = 'x'.repeat(32);
  assert.equal((await post('/v1/register', { fp: b.fingerprint, token: tok })).s, 401); // no proof: squat rejected
  const reg = async (id, token) => { const { nonce } = await (await fetch(base + '/v1/challenge?fp=' + encodeURIComponent(id.fingerprint))).json();
    return post('/v1/register', { fp: id.fingerprint, token, identity: id.publicJwk, signPub: id.signPubJwk, nonce, sig: await G.signData(id, `ghost-register|${id.fingerprint}|${nonce}`) }); };
  assert.equal((await reg(b, tok)).s, 200);
  assert.equal((await reg(b, 'y'.repeat(32))).s, 409); // hijack rejected even with proof, different token
  const env = await G.encryptFor(a, b.publicJwk, 'relay secret 👻', { theirFp: b.fingerprint });
  assert.ok(!JSON.stringify(env).includes('relay secret'));
  assert.equal((await post('/v1/send', { to: b.fingerprint, envelope: env })).j.delivered, true);
  assert.equal((await fetch(base + '/v1/inbox?fp=' + encodeURIComponent(b.fingerprint))).status, 401); // no token
  const r = await fetch(base + '/v1/inbox?fp=' + encodeURIComponent(b.fingerprint), { headers: { 'x-ghost-token': tok } });
  const { messages } = await r.json();
  assert.equal(messages.length, 1);
  assert.equal((await G.decryptFrom(b, messages[0].envelope)).text, 'relay secret 👻');
  const r2 = await fetch(base + '/v1/inbox?fp=' + encodeURIComponent(b.fingerprint), { headers: { 'x-ghost-token': tok } });
  assert.equal((await r2.json()).messages.length, 0); // deleted after delivery
  // block: sender silently dropped
  assert.equal((await post('/v1/block', { fp: b.fingerprint, target: a.fingerprint }, tok)).s, 200);
  assert.equal((await post('/v1/send', { to: b.fingerprint, envelope: env })).j.delivered, true); // silent drop, sender cannot tell
  // report: no plaintext accepted/stored in response
  const rep = await post('/v1/report', { fp: b.fingerprint, target: a.fingerprint, reason: 'spam' }, tok);
  assert.equal(rep.s, 200); assert.ok(!JSON.stringify(rep.j).includes('relay secret'));
  // smuggled plaintext field stripped by allowlist; SSRF push endpoint rejected
  await post('/v1/unblock', { fp: b.fingerprint, target: a.fingerprint }, tok);
  await post('/v1/send', { to: b.fingerprint, envelope: { ...env, text: 'PLAINTEXT-SMUGGLED' } });
  const r3 = await fetch(base + '/v1/inbox?fp=' + encodeURIComponent(b.fingerprint), { headers: { 'x-ghost-token': tok } });
  assert.ok(!JSON.stringify(await r3.json()).includes('PLAINTEXT-SMUGGLED'));
  assert.equal((await post('/v1/push-subscribe', { fp: b.fingerprint, subscription: { endpoint: 'http://169.254.169.254/latest/meta-data/' } }, tok)).s, 400);
  // plaintext-shaped send rejected
  assert.equal((await post('/v1/send', { to: b.fingerprint, envelope: { type: 'text', text: 'hi' } })).s, 400);
});
test('vapid JWT signs and verifies (ES256)', () => {
  const ecdh = createECDH('prime256v1'); ecdh.generateKeys();
  const jwt = vapidJwt('https://push.example.com', 'mailto:a@b.c', ecdh.getPrivateKey().toString('base64url'));
  const [h, p, sig] = jwt.split('.');
  const pub = ecdh.getPublicKey();
  const der = Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), pub]);
  const pem = `-----BEGIN PUBLIC KEY-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----`;
  assert.ok(createVerify('SHA256').update(`${h}.${p}`).verify({ key: pem, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'base64url')));
  assert.equal(JSON.parse(Buffer.from(p, 'base64url')).aud, 'https://push.example.com');
});
