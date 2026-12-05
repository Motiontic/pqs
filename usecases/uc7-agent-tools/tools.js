// uc7-tools: a JSON-RPC 2.0 tool server that runs only signed agent tool calls (pql-call/v0) and
// writes every decision to a hash-chained, signed audit log (pql-audit/v0). Format:
// packages/go/audit/FORMAT.md. Owner: L09-agent-audit.
//
//   GET  /health              up
//   POST /rpc                 {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"call":<signed call>}}
//   GET  /audit/log           the audit log, JSON Lines
//   GET  /audit/head          {"entries": n, "head": "<hash of the last entry>"}
//   GET  /keys/audit-public   the public sign keyset that verifies the log
//   POST /audit/verify        body: a log (JSON Lines); verified with this server's audit key,
//                             anchored to this server's own length and head (a cut-off copy fails)
//
// Trust: the server knows one agent, PQL_UC7_AGENT_ID (default "uc7-agent"). Its public sign keyset
// is fetched once from the agent's internal URL (PQL_UC7_AGENT_URL/keys/public) and pinned for the
// life of the process; calls under any other agent id, or signed by any other key, are refused.
// In production the agent's public keyset is provisioned out of band instead.
'use strict';
const http = require('node:http');

const SERVICE = 'uc7-tools';
const port = Number(process.env.PORT) || 8702;
const AGENT_ID = process.env.PQL_UC7_AGENT_ID || 'uc7-agent';
const AGENT_URL = process.env.PQL_UC7_AGENT_URL || '';
const MAX_BODY = 256 * 1024;
const MAX_ENTRIES = 10000; // the log is in memory; when it is full every call is refused (fail closed)
// POST /audit/verify must take a full log: an entry is about 5 KB (mostly its ML-DSA-65 + Ed25519
// signature) and at most 6 KiB, since every event field is length-bounded.
const MAX_LOG_BODY = MAX_ENTRIES * 6 * 1024;

const TOOLS = {
  add(args) {
    if (!args || typeof args.a !== 'number' || typeof args.b !== 'number') throw new RangeError('add wants {"a": number, "b": number}');
    return { sum: args.a + args.b };
  },
  echo(args) {
    if (!args || typeof args.text !== 'string') throw new RangeError('echo wants {"text": string}');
    return { text: args.text };
  },
};

async function main() {
  const { audit, keyset } = await import('../../packages/ts/index.ts');
  const logKeys = keyset.create('sign'); // generated in the sandbox, never written to disk
  const logPublic = keyset.toPublic(logKeys);
  const log = new audit.AuditLog(logKeys);
  const replay = new audit.ReplayCache();

  // Pinned agent key: fetched once, then fixed for the life of the process.
  let agentKeys = null;
  let pinning = null;
  async function pinAgent() {
    if (agentKeys) return agentKeys;
    if (!AGENT_URL) return null;
    pinning ??= (async () => {
      try {
        const r = await fetch(new URL('/keys/public', AGENT_URL), { signal: AbortSignal.timeout(5000) });
        if (!r.ok) return null;
        const body = await r.json();
        if (!body || body.agent !== AGENT_ID) return null;
        const ks = keyset.toPublic(keyset.load(body.keyset));
        if (ks.purpose !== 'sign') return null;
        agentKeys = ks;
        console.log(`${SERVICE}: pinned ${AGENT_ID} sign key ${ks.primary.kid}`);
        return ks;
      } catch (e) {
        console.error(`${SERVICE}: cannot fetch the agent key: ${e.message}`);
        return null;
      } finally {
        pinning = null;
      }
    })();
    return pinning;
  }

  const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
  const pick = (v, re) => (typeof v === 'string' && re.test(v) ? v : null);

  // Every decision goes to the log; refused calls record only well-formed claimed fields.
  function record(call, decision, reason) {
    const c = call && typeof call === 'object' && !Array.isArray(call) ? call : {};
    const ev = {
      decision,
      ...(reason ? { reason } : {}),
      agent: pick(c.agent, ID_RE),
      tool: pick(c.tool, ID_RE),
      args_sha256: pick(c.args_sha256, /^[0-9a-f]{64}$/),
      nonce: pick(c.nonce, /^[0-9a-f]{32}$/),
      call_ts: Number.isSafeInteger(c.ts) ? c.ts : null,
    };
    return log.append(ev);
  }

  async function toolsCall(params) {
    if (log.length >= MAX_ENTRIES) return { error: { code: -32003, message: 'audit log full' } };
    const call = params && typeof params === 'object' ? params.call : undefined;
    if (!call || typeof call !== 'object' || Array.isArray(call) || typeof call.sig !== 'string' || call.sig === '') {
      const e = record(call, 'refused', 'unsigned');
      return { error: { code: -32001, message: 'call refused', data: { reason: 'unsigned', audit_seq: e.seq } } };
    }
    const keys = await pinAgent();
    let ok;
    try {
      ok = audit.verifyCall(call, { keysFor: (a) => (a === AGENT_ID ? keys : null), replay });
    } catch (err) {
      if (!(err instanceof audit.CallError)) throw err;
      const e = record(call, 'refused', err.reason);
      return { error: { code: -32001, message: 'call refused', data: { reason: err.reason, audit_seq: e.seq } } };
    }
    const tool = Object.hasOwn(TOOLS, ok.tool) ? TOOLS[ok.tool] : null;
    let result;
    try {
      if (!tool) throw new RangeError(`unknown tool ${ok.tool}`);
      result = tool(JSON.parse(ok.args));
    } catch (err) {
      const e = record(ok, 'failed', 'bad tool or args');
      return { error: { code: -32602, message: String(err.message), data: { audit_seq: e.seq } } };
    }
    const e = record(ok, 'accepted');
    return { result: { ...result, audit_seq: e.seq } };
  }

  async function rpc(req) {
    if (!req || typeof req !== 'object' || Array.isArray(req) || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } };
    }
    const id = typeof req.id === 'string' || typeof req.id === 'number' ? req.id : null;
    if (req.method !== 'tools/call') return { jsonrpc: '2.0', id, error: { code: -32601, message: 'method not found' } };
    return { jsonrpc: '2.0', id, ...(await toolsCall(req.params)) };
  }

  function send(res, code, body, type = 'application/json') {
    const s = type === 'application/json' ? JSON.stringify(body) + '\n' : body;
    res.writeHead(code, { 'content-type': type + '; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(s);
  }

  function readBody(req, limit = MAX_BODY) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let n = 0;
      let tooBig = false;
      req.on('data', (c) => {
        if (tooBig) return; // drained and dropped; the 413 closes the connection
        n += c.length;
        if (n > limit) { tooBig = true; chunks.length = 0; reject(Object.assign(new Error('body too large'), { status: 413 })); return; }
        chunks.push(c);
      });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }

  async function handle(req, res) {
    const path = new URL(req.url, 'http://x').pathname;
    if (req.method === 'GET' && path === '/health') return send(res, 200, { ok: true, service: SERVICE, agent_key_pinned: !!agentKeys });
    if (req.method === 'GET' && path === '/audit/log') return send(res, 200, log.text(), 'application/x-ndjson');
    if (req.method === 'GET' && path === '/audit/head') return send(res, 200, { entries: log.length, head: log.head });
    if (req.method === 'GET' && path === '/keys/audit-public') return send(res, 200, keyset.toJSON(logPublic, { secret: false }));
    if (req.method === 'POST' && path === '/audit/verify') return send(res, 200, audit.verify(logPublic, await readBody(req, MAX_LOG_BODY), { length: log.length, head: log.head }));
    if (req.method === 'POST' && path === '/rpc') {
      let body;
      try {
        // A call's ts must be a plain decimal integer on the wire (FORMAT.md §1). Plain JSON.parse
        // would turn "1.0" or "1e3" into an integer, so such a ts is kept as its source text and
        // verifyCall refuses the call as malformed.
        body = JSON.parse(await readBody(req), function (key, value, ctx) {
          if (key === 'ts' && typeof value === 'number' && this && this.v === 'pql-call/v0' && !/^(0|[1-9][0-9]*)$/.test(ctx?.source ?? '')) return String(ctx?.source ?? value);
          return value;
        });
      } catch (e) {
        if (e.status) throw e;
        return send(res, 200, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      }
      return send(res, 200, await rpc(body));
    }
    return send(res, 404, { error: 'not found', service: SERVICE });
  }

  http
    .createServer((req, res) => {
      handle(req, res).catch((e) => {
        if (e.status !== 413) console.error(`${SERVICE} error`, e);
        if (e.status === 413) res.setHeader('connection', 'close');
        if (!res.headersSent) send(res, e.status || 500, { error: e.status === 413 ? 'body too large' : 'internal error' });
        else res.end();
        if (e.status === 413) res.on('finish', () => req.destroy());
      });
    })
    .listen(port, '0.0.0.0', () => console.log(`${SERVICE} listening on :${port}`));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
