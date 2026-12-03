// uc6 scenario: the Go client (pqs tls.ClientConfig) against the Node server (pqs.tls.serverOptions).
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
const HYBRID = 'X25519MLKEM768';
const LATENCY_N = 20;

async function handshake(ctx, client, server, n = 1) {
  const u = new URL('/handshake', ctx.urls['uc6-tls-client']);
  u.searchParams.set('client', client);
  u.searchParams.set('server', server);
  u.searchParams.set('n', String(n));
  const r = await ctx.fetch(u, { signal: ctx.signal });
  const body = await r.json();
  if (r.status !== 200) throw new Error(`/handshake ${client}->${server}: HTTP ${r.status} ${JSON.stringify(body)}`);
  return body;
}

const said = (h) => (h.ok ? `client sees ${h.group}, server reports ${h.server_reported?.group} (${h.server_reported?.mode})` : `refused: ${h.error}`);
const both = (h, g) => h.ok === true && h.group === g && h.server_reported?.group === g;

export async function run(ctx) {
  const checks = [];
  const check = async (name, fn) => {
    try {
      const [ok, detail] = await fn();
      checks.push({ name, ok, detail });
    } catch (e) {
      checks.push({ name, ok: false, detail: String(e?.message ?? e) });
    }
  };

  await check('X25519MLKEM768 negotiated (Go client, Node server, /whoami)', async () => {
    const h = await handshake(ctx, 'hybrid', 'strict');
    return [both(h, HYBRID) && h.server_reported?.protocol === 'TLSv1.3', `${said(h)}, ${h.server_reported?.protocol}`];
  });

  await check('fallback off: classical-only client refused (downgrade attack)', async () => {
    const h = await handshake(ctx, 'classical', 'strict');
    return [h.ok === false, said(h)];
  });

  await check('fallback on: classical-only client accepted with X25519', async () => {
    const h = await handshake(ctx, 'classical', 'fallback');
    return [both(h, 'X25519') && h.server_reported?.mode === 'fallback', said(h)];
  });

  await check('fallback on: hybrid still preferred (both sides with fallback flag)', async () => {
    const h = await handshake(ctx, 'fallback', 'fallback');
    return [both(h, HYBRID), said(h)];
  });

  await check('handshake latency recorded', async () => {
    const pq = await handshake(ctx, 'hybrid', 'strict', LATENCY_N);
    const cl = await handshake(ctx, 'classical', 'fallback', LATENCY_N);
    const fine = (h) => h.ok && h.handshake?.n === LATENCY_N && Number.isFinite(h.handshake.median_ms) && h.handshake.median_ms > 0;
    const fmt = (h) => (h.ok ? `${h.group} median ${h.handshake.median_ms} ms, p95 ${h.handshake.p95_ms} ms (n=${h.handshake.n})` : `failed: ${h.error}`);
    return [fine(pq) && fine(cl), `${fmt(pq)}; ${fmt(cl)}`];
  });

  return { checks };
}
