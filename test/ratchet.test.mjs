import { test } from 'node:test'; import assert from 'node:assert';
import { generatePrekeyBundle, hybridInitiate, hybridRespond, mlkemSupported, verifyBundle } from '../hybrid.js';
import { generateIdentity } from '../crypto.js';
import { ratchetInitAlice, ratchetInitBob, ratchetEncrypt, ratchetDecrypt, serializeRatchet, deserializeRatchet } from '../ratchet.js';

async function session() {
  const aliceId = await generateIdentity(), bobId = await generateIdentity();
  const bob = await generatePrekeyBundle(bobId);
  await verifyBundle(bob.bundle);
  const { sk, hello } = await hybridInitiate(bob.bundle, aliceId);
  const sk2 = await hybridRespond(bob, hello);
  assert.deepEqual([...sk], [...sk2], 'hybrid SK agreement');
  return { alice: await ratchetInitAlice(sk, bob.bundle.dhPub), bobSt: ratchetInitBob(sk2, bob.dhPair), bob, hello };
}
test('hybrid X25519+ML-KEM handshake + ratchet ping-pong', async () => {
  console.log('ML-KEM supported here:', await mlkemSupported());
  const { alice, bobSt } = await session();
  for (let i = 0; i < 5; i++) {
    assert.equal(await ratchetDecrypt(bobSt, await ratchetEncrypt(alice, 'a' + i)), 'a' + i);
    assert.equal(await ratchetDecrypt(alice, await ratchetEncrypt(bobSt, 'b' + i)), 'b' + i);
  }
});
test('out-of-order + skipped keys + replay fails', async () => {
  const { alice, bobSt } = await session();
  const e0 = await ratchetEncrypt(alice, 'm0'), e1 = await ratchetEncrypt(alice, 'm1'), e2 = await ratchetEncrypt(alice, 'm2');
  assert.equal(await ratchetDecrypt(bobSt, e2), 'm2');
  assert.equal(await ratchetDecrypt(bobSt, e0), 'm0');
  assert.equal(await ratchetDecrypt(bobSt, e1), 'm1');
  await assert.rejects(() => ratchetDecrypt(bobSt, e1)); // replay: key deleted
});
test('tamper + serialize roundtrip + forward secrecy state moves', async () => {
  const { alice, bobSt } = await session();
  const e = await ratchetEncrypt(alice, 'secret');
  const bad = { ...e, ct: e.ct.slice(0, -4) + 'AAAA' };
  const bobCopy = deserializeRatchet(serializeRatchet(bobSt));
  await assert.rejects(() => ratchetDecrypt(bobCopy, bad));
  assert.equal(await ratchetDecrypt(bobSt, e), 'secret');
  const eNext = await ratchetEncrypt(alice, 'next');
  assert.notEqual(e.ct, eNext.ct); assert.equal(eNext.header.n, 1);
});
test('forged envelope does not desync session (clone-and-commit)', async () => {
  const { alice, bobSt } = await session();
  const e0 = await ratchetEncrypt(alice, 'real0');
  const forged = { ...e0, ct: e0.ct.slice(0, -4) + 'AAAA' };
  await assert.rejects(() => ratchetDecrypt(bobSt, forged));
  assert.equal(await ratchetDecrypt(bobSt, e0), 'real0');
});
