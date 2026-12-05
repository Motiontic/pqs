// Conformance matrix driver for the TypeScript SDK (conformance/matrix.mjs runs it).
//
//   node conformance/drivers/ts.ts produce JOB.json   keygen + seal + sign every job input
//   node conformance/drivers/ts.ts consume JOB.json   open + verify every job task, write results
//   node conformance/drivers/ts.ts issue JOB.json     create a token keyset, issue every job token
//   node conformance/drivers/ts.ts batch CONFIG.json  differential fuzzing: JSON lines on stdin/stdout
//
// The JSON job/result protocol is documented in conformance/README.md. The driver only calls the
// public SDK surface; it never judges results (the orchestrator does).
import crypto from 'node:crypto';
import fs from 'node:fs';
import readline from 'node:readline';
import { keyset, seal, sign, tokens } from '../../packages/ts/index.ts';

const [cmd, jobPath] = process.argv.slice(2);
const job = JSON.parse(fs.readFileSync(jobPath, 'utf8'));
const read = (p: string): Buffer => fs.readFileSync(p);

// ---- batch mode (conformance/diff.mjs; protocol in conformance/README.md) ----
// One JSON request per stdin line, one JSON result per stdout line, in order. Every input goes
// through the public API only; the driver reports, the orchestrator judges.
const EXPECTED: Record<string, [string, string]> = {
  open: ['PQLOpenError', 'open-error'],
  verify: ['PQLVerifyError', 'verify-error'],
  check: ['PQLVerifyError', 'verify-error'],
  load: ['PQLError', 'keyset-error'], // the TS SDK raises the base PQLError for keyset problems
};

/** Canonical JSON: sorted keys (code point order), no spaces, non-ASCII and controls as \uXXXX. */
function canon(v: unknown): string {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') return Number.isInteger(v) ? v.toFixed(0) : JSON.stringify(v);
  if (typeof v === 'string') {
    let o = '"';
    for (let i = 0; i < v.length; i++) {
      const c = v.charCodeAt(i);
      const ch = v[i];
      if (ch === '"') o += '\\"';
      else if (ch === '\\') o += '\\\\';
      else if (ch === '\n') o += '\\n';
      else if (ch === '\r') o += '\\r';
      else if (ch === '\t') o += '\\t';
      else if (ch === '\b') o += '\\b';
      else if (ch === '\f') o += '\\f';
      else if (c < 0x20 || c > 0x7e) o += '\\u' + c.toString(16).padStart(4, '0');
      else o += ch;
    }
    return o + '"';
  }
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
    return '{' + keys.map((k) => canon(k) + ':' + canon(o[k])).join(',') + '}';
  }
  throw new Error(`canon: unsupported ${typeof v}`);
}
const sha256 = (b: Uint8Array | string): string => crypto.createHash('sha256').update(b).digest('hex');

async function batch(cfg: {
  keysets: Record<string, { seal?: string; sign?: string }>;
  token?: string;
  iss: string;
  aud: string;
  now: number;
}) {
  const loadFile = (p: string) => keyset.load(read(p));
  const ks: Record<string, { seal?: keyset.Keyset; sign?: keyset.Keyset }> = {};
  for (const [suite, f] of Object.entries(cfg.keysets)) {
    ks[suite] = { seal: f.seal ? loadFile(f.seal) : undefined, sign: f.sign ? loadFile(f.sign) : undefined };
  }
  const tokKs = cfg.token ? loadFile(cfg.token) : undefined;
  const need = <T>(x: T | undefined): T => {
    if (x === undefined) throw new Error('driver: no keyset for this input');
    return x;
  };
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (line === '') continue;
    const q = JSON.parse(line) as { op: string; suite: string; text: boolean; data: string; msg?: string };
    const data = Buffer.from(q.data, 'base64');
    let out: Record<string, string>;
    try {
      let h: string;
      if (q.op === 'open') {
        h = sha256(seal.open(need(ks[q.suite]?.seal), q.text ? data.toString('utf8') : data));
      } else if (q.op === 'verify') {
        sign.verify(need(ks[q.suite]?.sign), Buffer.from(q.msg ?? '', 'base64'), q.text ? data.toString('utf8') : data);
        h = '';
      } else if (q.op === 'check') {
        h = sha256(canon(tokens.check(need(tokKs), data.toString('utf8'), { iss: cfg.iss, aud: cfg.aud, now: cfg.now })));
      } else if (q.op === 'load') {
        const k = keyset.load(data);
        // created is compared as YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ (fraction padded to 9 digits), so the
        // SDKs must agree on the instant, not just on accepting the file.
        const created = (c: string) => { const [s, f = ''] = c.slice(0, -1).split('.'); return `${s}.${f.padEnd(9, '0')}Z`; };
        h = sha256(canon({ purpose: k.purpose, keys: k.keys.map((x) => ({ kid: x.kid, suite: x.suite, status: x.status, created: created(x.created), secret: x.hasSecret })) }));
      } else {
        throw new Error(`driver: unknown op ${q.op}`);
      }
      out = { r: 'accept', h };
    } catch (e) {
      const cls = e instanceof Error ? e.constructor.name : typeof e;
      const [want, canonical] = EXPECTED[q.op] ?? ['', ''];
      out = { r: 'reject', e: cls === want ? canonical : 'other', cls, msg: cls === want ? '' : String((e as Error)?.message ?? e).slice(0, 200) };
    }
    process.stdout.write(JSON.stringify(out) + '\n');
  }
}

if (cmd === 'produce') {
  // job.suite (v0.1): PQL-DEFAULT when absent, else PQL-HIGH / PQL-CNSA.
  const suite = job.suite ?? 'PQL-DEFAULT';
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
} else if (cmd === 'issue') {
  // Differential fuzzer setup (conformance/diff.mjs): a token keyset and one token per claims set.
  const tokKs = keyset.create('token');
  fs.writeFileSync(job.keysets.token_private, keyset.serialize(tokKs, { secret: true }), { mode: 0o600 });
  fs.writeFileSync(job.keysets.token_public, keyset.serialize(keyset.toPublic(tokKs)));
  const priv = keyset.load(read(job.keysets.token_private).toString('utf8'));
  job.tokens.forEach((t: { claims: Record<string, unknown>; out: string }) => {
    fs.writeFileSync(t.out, tokens.issue(priv, t.claims, { now: job.now }));
  });
} else if (cmd === 'batch') {
  await batch(job);
} else {
  process.stderr.write('usage: ts.ts produce|consume|issue|batch JOB.json\n');
  process.exit(2);
}

