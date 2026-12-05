// uc7 scenario: a Python agent signs AI tool calls, a Node JSON-RPC tool server runs only valid
// ones and logs every decision to a hash-chained, signed audit log. Unsigned, forged, tampered and
// replayed calls must be refused; one edited log entry must be found by `pql audit verify` (Go,
// usecases/uc7-agent-tools/bin/pql) and by the tool server's own verifier (TypeScript).
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const AGENT_ID = 'uc7-agent';

export async function run(ctx) {
  const { audit, keyset } = await import(new URL('../../packages/ts/index.ts', import.meta.url).href);
  const agent = ctx.urls['uc7-agent'];
  const tools = ctx.urls['uc7-tools'];
  const signal = ctx.signal;
  const checks = [];
  const check = (name, ok, detail) => checks.push({ name, ok: !!ok, ...(detail !== undefined ? { detail } : {}) });

  async function post(base, p, body, raw = false) {
    const r = await fetch(new URL(p, base), { method: 'POST', headers: { 'content-type': 'application/json' }, body: raw ? body : JSON.stringify(body), signal });
    return { status: r.status, body: await r.json() };
  }
  async function get(base, p, text = false) {
    const r = await fetch(new URL(p, base), { signal });
    return { status: r.status, body: text ? await r.text() : await r.json() };
  }
  let rpcId = 1000;
  const rpcCall = (params) => post(tools, '/rpc', { jsonrpc: '2.0', id: rpcId++, method: 'tools/call', params });
  const refusedWith = (res, reason) =>
    res.status === 200 && res.body.error?.code === -32001 && res.body.error?.data?.reason === reason && res.body.result === undefined;
  const short = (res) => JSON.stringify(res.body).slice(0, 300);

  // 1. Signed call accepted: the agent signs add(2, 3) and the tool server runs it.
  const act = await post(agent, '/act', { tool: 'add', args: { a: 2, b: 3 } });
  const signed = act.body?.call;
  check('signed call accepted', act.status === 200 && act.body.rpc?.result?.sum === 5 && signed?.agent === AGENT_ID && typeof signed?.sig === 'string', short(act));

  // 2. Unsigned calls refused: no call envelope at all, and a call with its signature stripped.
  const bare = await rpcCall({ tool: 'add', args: { a: 2, b: 3 } });
  const { sig: _sig, ...stripped } = signed ?? {};
  const noSig = await rpcCall({ call: { ...stripped, nonce: '0'.repeat(32) } });
  check('unsigned call refused', refusedWith(bare, 'unsigned') && refusedWith(noSig, 'unsigned'), `${short(bare)} ${short(noSig)}`);

  // 3. Forged call refused: an attacker's own ML-DSA key signs a call claiming to be the agent.
  const attacker = keyset.create('sign');
  const forged = await rpcCall({ call: audit.signCall(attacker, { agent: AGENT_ID, tool: 'add', args: { a: 1, b: 1 } }) });
  // ...and one claiming an agent id the server does not know.
  const stranger = await rpcCall({ call: audit.signCall(attacker, { agent: 'evil-agent', tool: 'add', args: { a: 1, b: 1 } }) });
  check('forged call refused', refusedWith(forged, 'signature') && refusedWith(stranger, 'agent'), `${short(forged)} ${short(stranger)}`);

  // 4. Tampered call refused: the agent's real call with its args edited in flight.
  const tamperedArgs = await rpcCall({ call: { ...signed, args: '{"a":2,"b":3000}' } });
  const tamperedArgsAndHash = await rpcCall({
    call: { ...signed, args: '{"a":2,"b":3000}', args_sha256: (await import('node:crypto')).createHash('sha256').update('{"a":2,"b":3000}').digest('hex') },
  });
  // Regression: ISSUE-001 (found by /qa on 2026-12-04): the real call with its ts re-encoded as
  // "N.0" on the wire must be refused as malformed (FORMAT.md: integers have no fraction), not
  // parsed as N and checked further.
  const floatTs = await post(tools, '/rpc', JSON.stringify({ jsonrpc: '2.0', id: rpcId++, method: 'tools/call', params: { call: signed } }).replace(`"ts":${signed?.ts}`, `"ts":${signed?.ts}.0`), true);
  check(
    'tampered call refused',
    refusedWith(tamperedArgs, 'args') && refusedWith(tamperedArgsAndHash, 'signature') && refusedWith(floatTs, 'malformed'),
    `${short(tamperedArgs)} ${short(tamperedArgsAndHash)} ${short(floatTs)}`,
  );

  // 5. Replayed call refused: the exact accepted call sent again.
  const replayed = await rpcCall({ call: signed });
  check('replayed call refused', refusedWith(replayed, 'replay'), short(replayed));

  // 6. The audit log verifies with Go (`pql audit verify`) and records accepted and refused calls.
  const logText = (await get(tools, '/audit/log', true)).body;
  const pub = (await get(tools, '/keys/audit-public')).body;
  const head = (await get(tools, '/audit/head')).body;
  const entries = logText.trimEnd().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  const events = entries.map((e) => JSON.parse(e.event));
  const replaySeq = replayed.body.error?.data?.audit_seq;
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'pql-uc7-'));
  try {
    const pubPath = path.join(dir, 'audit-public.json');
    const logPath = path.join(dir, 'audit.jsonl');
    const badPath = path.join(dir, 'audit-edited.jsonl');
    await fs.writeFile(pubPath, JSON.stringify(pub));
    await fs.writeFile(logPath, logText);
    const good = await pql(ctx, ['audit', 'verify', '-k', pubPath, '--length', String(head.entries), '--head', head.head, logPath]);
    const decisions = new Set(events.map((e) => `${e.decision}:${e.reason ?? ''}`));
    // Regression: ISSUE-002 (found by /qa on 2026-12-04): the tool server's verifier refused logs
    // over 256 KiB (about 50 entries) with 413. The live log repeated past that size must get a
    // verdict: first bad entry = the first repeated line, reason seq.
    const reps = Math.ceil((300 * 1024) / Math.max(logText.length, 1)) + 1;
    const big = await post(tools, '/audit/verify', logText.repeat(reps), true).catch((e) => ({ status: 0, body: { error: String(e) } }));
    const bigOk = big.status === 200 && big.body.ok === false && big.body.firstBad === head.entries && big.body.reason === 'seq';
    const recorded = ['accepted:', 'refused:unsigned', 'refused:signature', 'refused:agent', 'refused:args', 'refused:replay'].every((d) => decisions.has(d));
    check(
      'audit log verifies and records every decision',
      good.code === 0 && good.stdout === `ok ${head.entries} ${head.head}\n` && recorded && entries.length === head.entries && bigOk,
      `pql: exit ${good.code} ${JSON.stringify(good.stdout + good.stderr)}; ${entries.length} entries; decisions ${[...decisions].join(', ')}; ` +
        `${logText.length * reps}-byte log: ${short(big)}`,
    );

    // 7. Edited log entry detected: rewrite the replay refusal as "accepted" (a cover-up). Both
    //    verifiers must name exactly that entry as the first bad one.
    let edited = null;
    if (Number.isSafeInteger(replaySeq) && replaySeq < entries.length) {
      const lines = logText.trimEnd().split('\n');
      const e = JSON.parse(lines[replaySeq]);
      const ev = JSON.parse(e.event);
      ev.decision = 'accepted';
      delete ev.reason;
      e.event = JSON.stringify(ev);
      lines[replaySeq] = JSON.stringify(e);
      edited = lines.join('\n') + '\n';
    }
    if (edited === null) {
      check('edited log entry detected', false, `no audit_seq for the replayed call: ${short(replayed)}`);
    } else {
      await fs.writeFile(badPath, edited);
      // The same anchor as the good log: the anchor is required, and the edit must still be named.
      const bad = await pql(ctx, ['audit', 'verify', '-k', pubPath, '--length', String(head.entries), '--head', head.head, badPath]);
      const server = await post(tools, '/audit/verify', edited, true);
      check(
        'edited log entry detected',
        bad.code === 1 && bad.stdout === `bad entry ${replaySeq}: hash\n` && server.body.ok === false && server.body.firstBad === replaySeq && server.body.reason === 'hash',
        `edited entry ${replaySeq}; pql: exit ${bad.code} ${JSON.stringify(bad.stdout + bad.stderr)}; tools: ${short(server)}`,
      );
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
  return { checks };
}

// Runs usecases/uc7-agent-tools/bin/pql (built by `make build` from cmd/pql).
function pql(ctx, args) {
  const bin = path.join(ctx.dir, 'bin', 'pql');
  return new Promise((resolve) => {
    execFile(bin, args, { timeout: 30000, signal: ctx.signal }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout, stderr: stderr || (err && typeof err.code !== 'number' ? String(err.message) : '') });
    });
  });
}
