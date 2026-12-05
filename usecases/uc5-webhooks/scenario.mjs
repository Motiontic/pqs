// uc5 scenario: the Go sender signs webhooks (ML-DSA-44, packages/go/webhooks) and the Python
// receiver verifies them (packages/py pql.webhooks). The scenario plays the attacker: it replays,
// edits and re-times deliveries. Contract: usecases/harness/lib.js (run(ctx) -> { checks }).
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));

export async function run(ctx) {
  const sender = ctx.urls['uc5-sender'];
  const receiver = ctx.urls['uc5-receiver'];
  const json = async (r) => ({ status: r.status, body: await r.json() });
  const send = async (req) =>
    json(await ctx.fetch(new URL('/send', sender), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(req),
      signal: ctx.signal,
    }));
  const post = async (body, signature) =>
    json(await ctx.fetch(new URL('/webhook', receiver), {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(signature !== undefined ? { 'PQL-Webhook-Signature': signature } : {}) },
      body,
      signal: ctx.signal,
    }));
  const delivered = (r) => (r.status === 200 ? r.body : { status: 0, response: r.body });
  const accepted = (d) => d.status === 200 && d.response?.accepted === true;
  const rejectedFor = (r, reason) => r.status === 401 && r.body?.accepted === false && r.body?.reason === reason;
  const show = (x) => JSON.stringify(x);
  const checks = [];

  // 1. valid webhook: Go signs, Python verifies
  const valid = delivered(await send({ type: 'invoice.paid' }));
  checks.push({
    name: 'valid webhook accepted',
    ok: accepted(valid) && valid.response.kid === valid.kid,
    detail: `receiver ${valid.status} ${show(valid.response)}; header ${String(valid.delivery?.signature).slice(0, 40)}...`,
  });
  const { body, signature } = valid.delivery ?? {};

  // 2. replay: the exact same request again, straight to the receiver
  {
    const r = await post(body, signature);
    checks.push({ name: 'replay rejected', ok: rejectedFor(r, 'replay'), detail: `${r.status} ${show(r.body)}` });
  }

  // 3. edited body: same signature header, amount changed
  {
    const edited = String(body).replace('"amount":4200', '"amount":999999');
    const r = await post(edited, signature);
    checks.push({
      name: 'edited body rejected',
      ok: edited !== body && rejectedFor(r, 'bad_signature'),
      detail: `${r.status} ${show(r.body)}`,
    });
  }

  // 4. unknown key: a valid ML-DSA-44 signature from a key the receiver does not trust
  {
    const d = delivered(await send({ type: 'invoice.paid', key: 'rogue' }));
    const r = d.response ?? {};
    checks.push({
      name: 'unknown key rejected',
      ok: d.status === 401 && r.accepted === false && r.reason === 'unknown_key' && d.kid !== valid.kid,
      detail: `${d.status} ${show(r)}`,
    });
  }

  // 5. outside the 5-minute window, in both directions; 4 minutes old is still inside
  {
    const old = delivered(await send({ type: 'invoice.paid', skew_seconds: -360 }));
    const future = delivered(await send({ type: 'invoice.paid', skew_seconds: 360 }));
    const inside = delivered(await send({ type: 'invoice.paid', skew_seconds: -240 }));
    const expired = (d) => d.status === 401 && d.response?.reason === 'expired';
    checks.push({
      name: 'outside 5-minute window rejected',
      ok: expired(old) && expired(future) && accepted(inside),
      detail: `-6m: ${old.status} ${old.response?.reason}; +6m: ${future.status} ${future.response?.reason}; -4m: ${inside.status} accepted=${inside.response?.accepted}`,
    });
  }

  // 6. missing or mangled header
  {
    const r1 = await post(body, undefined);
    const r2 = await post(body, String(signature).replace('t=', 't=0'));
    checks.push({
      name: 'missing or malformed signature rejected',
      ok: rejectedFor(r1, 'malformed') && rejectedFor(r2, 'malformed'),
      detail: `no header: ${r1.status} ${r1.body?.reason}; mangled: ${r2.status} ${r2.body?.reason}`,
    });
  }

  // 7. third SDK: the Node SDK verifies the Go-signed delivery byte for byte
  {
    let ok = false;
    let detail;
    try {
      const sdk = await import(pathToFileURL(path.join(HERE, '..', '..', 'packages', 'ts', 'index.ts')).href);
      const keys = await json(await ctx.fetch(new URL('/keys', sender), { signal: ctx.signal }));
      const pub = Buffer.from(keys.body.keys[0].public, 'base64url');
      const kid = new sdk.webhooks.Verifier([pub], { cache: new sdk.webhooks.ReplayCache() }).verify(signature, Buffer.from(body));
      ok = kid === valid.kid;
      detail = `node verified kid ${kid}`;
    } catch (e) {
      detail = String(e?.message ?? e);
    }
    checks.push({ name: 'node sdk verifies the go signature', ok, detail });
  }
  return { checks };
}
