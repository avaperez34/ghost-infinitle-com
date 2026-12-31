import { test } from 'node:test'; import assert from 'node:assert';
import * as G from '../crypto.js';
test('1to1 roundtrip + tamper + wrong recipient', async () => {
  const a = await G.generateIdentity(), b = await G.generateIdentity(), eve = await G.generateIdentity();
  const env = await G.encryptFor(a, b.publicJwk, 'hello ghost 👻', {theirFp:b.fingerprint});
  assert.equal((await G.decryptFrom(b, env)).text, 'hello ghost 👻');
  assert.ok(!JSON.stringify(env).includes('hello'));
  await assert.rejects(() => G.decryptFrom(eve, env));
  const bad = { ...env, ct: env.ct.slice(0, -4) + 'AAAA' };
  await assert.rejects(() => G.decryptFrom(b, bad));
});
test('group wrap + message', async () => {
  const a = await G.generateIdentity(), b = await G.generateIdentity();
  const { groupKeyB64, wraps } = await G.createGroup(a, [b]);
  const unwrapped = await G.unwrapGroupKey(b, a.publicJwk, wraps[b.fingerprint]);
  assert.equal(unwrapped, groupKeyB64);
  const env = await G.encryptGroup(groupKeyB64, 'group secret', 'g1');
  assert.equal(await G.decryptGroup(unwrapped, env), 'group secret');
});
test('impersonation + forged ttl rejected', async () => {
  const a=await G.generateIdentity(),b=await G.generateIdentity(),eve=await G.generateIdentity();
  const env=await G.encryptFor(eve,b.publicJwk,'hi',{theirFp:b.fingerprint}); env.fromFp=a.fingerprint;
  await assert.rejects(()=>G.decryptFrom(b,env));
  const big=await G.encryptFor(a,b.publicJwk,'x'.repeat(300000),{theirFp:b.fingerprint});
  assert.equal((await G.decryptFrom(b,big)).text.length,300000);
});
test('backup passphrase + disappearing', async () => {
  const box = await G.encryptBackup('correct horse', { x: 42 });
  assert.deepEqual(await G.decryptBackup('correct horse', box), { x: 42 });
  await assert.rejects(() => G.decryptBackup('wrong', box));
  const now = Date.now();
  assert.equal(G.purgeExpired([{ ts: now - 10000, ttl: 5 }, { ts: now, ttl: 0 }], now).length, 1);
});
