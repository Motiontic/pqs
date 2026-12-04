// Conformance matrix driver for the TypeScript SDK (conformance/matrix.mjs runs it).
//
//   node conformance/drivers/ts.ts produce JOB.json   keygen + seal + sign every job input
//   node conformance/drivers/ts.ts consume JOB.json   open + verify every job task, write results
//
// The JSON job/result protocol is documented in conformance/README.md. The driver only calls the
// public SDK surface; it never judges results (the orchestrator does).
import fs from 'node:fs';
import { keyset, seal, sign } from '../../packages/ts/index.ts';

const [cmd, jobPath] = process.argv.slice(2);
const job = JSON.parse(fs.readFileSync(jobPath, 'utf8'));
const read = (p: string): Buffer => fs.readFileSync(p);

if (cmd === 'produce') {
  // job.suite (v0.1): PQS-DEFAULT when absent, else PQS-HIGH / PQS-CNSA.
  const suite = job.suite ?? 'PQS-DEFAULT';
  const sealKs = keyset.create('seal', { suite });
  const signKs = keyset.create('sign', { suite });
  fs.writeFileSync(job.keysets.seal_private, keyset.serialize(sealKs, { secret: true }), { mode: 0o600 });
  fs.writeFileSync(job.keysets.seal_public, keyset.serialize(keyset.toPublic(sealKs)));
  fs.writeFileSync(job.keysets.sign_private, keyset.serialize(signKs, { secret: true }), { mode: 0o600 });
  fs.writeFileSync(job.keysets.sign_public, keyset.serialize(keyset.toPublic(signKs)));
  // Seal with the public (encrypt-only) keyset as reloaded from its file, like a real sender.
  const sealPub = keyset.load(read(job.keysets.seal_public).toString('utf8'));
  for (const c of job.seal) {
    const env = seal.seal(sealPub, read(c.input));
    fs.writeFileSync(c.out_bin, env);
    fs.writeFileSync(c.out_text, seal.toText(env));
  }
  const signPriv = keyset.load(read(job.keysets.sign_private).toString('utf8'));
  for (const c of job.sign) {
    const sig = sign.sign(signPriv, read(c.input));
    fs.writeFileSync(c.out_bin, sig);
    fs.writeFileSync(c.out_text, sign.toText(sig));
  }
} else if (cmd === 'consume') {
  const sealPriv = keyset.load(read(job.keysets.seal_private).toString('utf8'));
  const signPub = keyset.load(read(job.keysets.sign_public).toString('utf8'));
  const open = job.open.map((t: { envelope: string; text: boolean }) => {
    try {
      const raw = t.text ? read(t.envelope).toString('utf8') : read(t.envelope);
      return { ok: true, plaintext: seal.open(sealPriv, raw).toString('base64') };
    } catch (e) {
      return { ok: false, error: (e as Error).name };
    }
  });
  const verify = job.verify.map((t: { signature: string; message: string; text: boolean }) => {
    try {
      const raw = t.text ? read(t.signature).toString('utf8') : read(t.signature);
      sign.verify(signPub, read(t.message), raw);
      return { ok: true };
    } catch (e) {
      return { ok: false, error: (e as Error).name };
    }
  });
  fs.writeFileSync(job.results, JSON.stringify({ open, verify }));
} else {
  process.stderr.write('usage: ts.ts produce|consume JOB.json\n');
  process.exit(2);
}
