// uc4 scenario: a release signed by `pql sign --release` (detached .pqlsig) is checked by the Node
// installer before it installs. Contract: usecases/harness/lib.js (run(ctx) -> { checks }).
import crypto from 'node:crypto';

const STRIP = 64; // Ed25519 signature: the classic half at the end of a PQLG composite signature

function decodeSig(text) {
  const t = text.trim();
  if (!t.startsWith('pqlg.')) throw new Error('not a pqlg text signature');
  return Buffer.from(t.slice(5), 'base64url');
}
const encodeSig = (b) => 'pqlg.' + Buffer.from(b).toString('base64url') + '\n';

export async function run(ctx) {
  const base = ctx.urls['uc4-installer'];
  const get = async (p) => {
    const r = await ctx.fetch(new URL(p, base), { signal: ctx.signal });
    return { status: r.status, body: await r.json() };
  };
  const install = async (name, artifact, signature) => {
    const r = await ctx.fetch(new URL('/install', base), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name, artifact: Buffer.from(artifact).toString('base64'), signature }),
      signal: ctx.signal,
    });
    return { status: r.status, body: await r.json() };
  };
  const rejected = (r) => r.status === 400 && r.body.installed === false;
  const show = (r) => `${r.status} ${JSON.stringify(r.body)}`;

  const rel = await get('/release');
  if (rel.status !== 200) throw new Error(`GET /release: ${show(rel)}`);
  const { name, signature, wrong_key_signature: wrongSig } = rel.body;
  const artifact = Buffer.from(rel.body.artifact, 'base64');
  const sig = decodeSig(signature);
  const checks = [];

  // 1. valid install
  {
    const r = await install(name, artifact, signature);
    const want = crypto.createHash('sha256').update(artifact).digest('hex');
    checks.push({
      name: 'valid install ok',
      ok: r.status === 200 && r.body.installed === true && r.body.sha256 === want && sig.length === 3388,
      detail: `.pqlsig ${signature.trim().length} chars (${sig.length}-byte PQLG); install ${show(r)}`,
    });
  }

  // 2. flipped byte: in the artifact, and in the signature
  {
    const a = Buffer.from(artifact);
    a[a.length >> 1] ^= 0x01;
    const s = Buffer.from(sig);
    s[200] ^= 0x01;
    const r1 = await install(name, a, signature);
    const r2 = await install(name, artifact, encodeSig(s));
    checks.push({
      name: 'flipped byte fails',
      ok: rejected(r1) && rejected(r2),
      detail: `artifact bit flip: ${show(r1)}; signature bit flip: ${show(r2)}`,
    });
  }

  // 3. wrong key: a valid PQLG over the same artifact from an untrusted keyset
  {
    const r = await install(name, artifact, wrongSig);
    checks.push({ name: 'wrong key fails', ok: rejected(r) && wrongSig !== signature, detail: show(r) });
  }

  // 4. stripped classic half: drop the Ed25519 signature; also keep the length but zero it
  {
    const stripped = sig.subarray(0, sig.length - STRIP);
    const zeroed = Buffer.from(sig);
    zeroed.fill(0, sig.length - STRIP);
    const r1 = await install(name, artifact, encodeSig(stripped));
    const r2 = await install(name, artifact, encodeSig(zeroed));
    checks.push({
      name: 'stripped classic half fails',
      ok: rejected(r1) && rejected(r2),
      detail: `stripped (${stripped.length} bytes): ${show(r1)}; zeroed Ed25519 half: ${show(r2)}`,
    });
  }

  // The valid release still installs after the attacks (nothing was poisoned).
  {
    const r = await install(name, artifact, signature);
    checks.push({ name: 'valid install still ok after attacks', ok: r.status === 200 && r.body.installed === true, detail: show(r) });
  }
  return { checks };
}
