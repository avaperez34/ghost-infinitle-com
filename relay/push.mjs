// Web Push "tickle" (no payload): wakes the app, which then polls the relay inbox.
// No message content ever goes through push. VAPID keys via env: VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY (base64url, P-256), VAPID_SUBJECT.
import { createSign, createECDH, createPrivateKey } from 'node:crypto';
const b64u = b => Buffer.from(b).toString('base64url');
export function vapidJwt(audience, subject, privateKeyB64u) {
  const header = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const payload = b64u(JSON.stringify({ aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: subject }));
  const data = `${header}.${payload}`;
  const d = Buffer.from(privateKeyB64u, 'base64url');
  const ecdh = createECDH('prime256v1'); ecdh.setPrivateKey(d);
  const pub = ecdh.getPublicKey(); // 0x04 || x || y
  const key = createPrivateKey({ key: { kty: 'EC', crv: 'P-256', d: b64u(d), x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33)) }, format: 'jwk' });
  const sig = createSign('SHA256').update(data).sign({ key, dsaEncoding: 'ieee-p1363' });
  return `${data}.${b64u(sig)}`;
}
export async function sendTickle(subscription, env = process.env) {
  if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY) return { skipped: 'VAPID keys not configured' };
  const aud = new URL(subscription.endpoint).origin;
  const jwt = vapidJwt(aud, env.VAPID_SUBJECT || 'mailto:admin@example.com', env.VAPID_PRIVATE_KEY);
  const r = await fetch(subscription.endpoint, {
    method: 'POST',
    headers: { TTL: '86400', Urgency: 'high', Authorization: `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY}` },
  });
  return { status: r.status };
}
if (process.argv[2] === 'genkeys') {
  const ecdh = createECDH('prime256v1'); ecdh.generateKeys();
  console.log('VAPID_PUBLIC_KEY=' + b64u(ecdh.getPublicKey()));
  console.log('VAPID_PRIVATE_KEY=' + b64u(ecdh.getPrivateKey()));
  console.log('Keep the private key secret (server env only).');
}
