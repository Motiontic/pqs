// uc2 scenario: sealed customer fields in Postgres (Go service uc2-customers).
// Contract: usecases/harness/lib.js (run(ctx) -> { checks: [{ name, ok, detail }] }).
//
// Checks: runs on a real Postgres server (uc2-postgres); field round-trip; ciphertext moved to another row (or column, or batch) fails;
// rotation without downtime (reads and writes keep succeeding while every data key is re-wrapped,
// then the old key is dropped and everything still opens); batch overhead < 5%.
import crypto from 'node:crypto';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function fakeCustomer(id, i) {
  const first = ['Ada', 'Grace', 'Alan', 'Edsger', 'Barbara', 'Donald', 'Frances', 'Leslie'][i % 8];
  const last = ['Lovelace', 'Hopper', 'Turing', 'Dijkstra', 'Liskov', 'Knuth', 'Allen', 'Lamport'][(i >> 3) % 8];
  return {
    id,
    name: `${first} ${last} ${i}`,
    email: `${first}.${last}.${i}@example.test`.toLowerCase(),
    ssn: `9${String(i % 100).padStart(2, '0')}-${String((i * 7) % 100).padStart(2, '0')}-${String((i * 13) % 10000).padStart(4, '0')}`,
  };
}

export async function run(ctx) {
  const base = ctx.urls['uc2-customers'];
  const checks = [];
  const check = (name, ok, detail) => checks.push({ name, ok: ok === true, ...(detail !== undefined ? { detail } : {}) });
  const run = 'r' + crypto.randomBytes(5).toString('hex');

  async function call(method, path, body) {
    const r = await ctx.fetch(new URL(path, base), {
      method,
      signal: ctx.signal,
      headers: body ? { 'content-type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    let json = null;
    try { json = await r.json(); } catch { /* empty */ }
    return { status: r.status, json };
  }
  const create = (customers) => call('POST', '/customers', { customers });

  // 0. a real Postgres server (the uc2-postgres service), not an embedded or in-process stand-in --
  const h = await call('GET', '/health');
  const pg = await ctx.fetch(new URL('/health', ctx.urls['uc2-postgres']), { signal: ctx.signal }).then((r) => r.json()).catch(() => null);
  // uc2 must be connected to *that* server: same version, same listen address (not, say, a
  // DATABASE_URL injected from elsewhere).
  check('runs on a real Postgres server',
    h.status === 200 && pg?.ok === true && /^PostgreSQL \d+/.test(pg.server ?? '')
      && h.json?.db === `${pg.server} at ${pg.listen}`,
    { customers_db: h.json?.db, postgres_service: pg });

  // 1. field round-trip ------------------------------------------------------------------------
  const people = [0, 1, 2].map((i) => fakeCustomer(`${run}-a${i}`, i));
  const created = await create(people);
  let ok = created.status === 201;
  let detail = { status: created.status, batch_id: created.json?.batch_id };
  if (ok) {
    for (const p of people) {
      const g = await call('GET', `/customers/${p.id}`);
      if (g.status !== 200 || JSON.stringify(g.json) !== JSON.stringify(p)) { ok = false; detail.mismatch = p.id; }
    }
    const b = await call('GET', `/batches/${created.json.batch_id}`);
    detail.batch_rows = b.json?.rows?.length;
    if (b.status !== 200 || b.json.rows.length !== 3) ok = false;
    const raw = await call('GET', `/customers/${people[0].id}/raw`);
    const stored = Buffer.from(raw.json?.email ?? '', 'hex');
    detail.stored_email_bytes = stored.length;
    if (raw.status !== 200 || stored.includes(Buffer.from(people[0].email)) || stored.length !== people[0].email.length + 29) ok = false;
  }
  check('field round-trip', ok, detail);

  // 2. ciphertext moved to another row / column / batch fails -----------------------------------
  const victims = [0, 1, 2, 3, 4].map((i) => fakeCustomer(`${run}-v${i}`, 10 + i));
  const other = [fakeCustomer(`${run}-o0`, 20)];
  const vb = await create(victims);
  const ob = await create(other);
  const tamper = (body) => call('POST', '/tamper', body);
  const get = (id) => call('GET', `/customers/${id}`);
  const attacks = [];
  if (vb.status === 201 && ob.status === 201) {
    await tamper({ op: 'move', from: victims[0].id, to: victims[1].id, column: 'email' });
    attacks.push(['email moved to another row', await get(victims[1].id)]);
    await tamper({ op: 'move', from: victims[2].id, to: victims[2].id, column: 'ssn', to_column: 'name' });
    attacks.push(['ssn moved to another column of the same row', await get(victims[2].id)]);
    await tamper({ op: 'swap_batch', from: other[0].id, to: victims[3].id });
    attacks.push(['row pointed at another batch key', await get(victims[3].id)]);
    await tamper({ op: 'truncate', to: victims[4].id, column: 'name' });
    attacks.push(['truncated field', await get(victims[4].id)]);
  }
  const source = await get(victims[0].id);
  check('ciphertext moved to another row fails',
    attacks.length === 4 && attacks.every(([, r]) => r.status === 422) && source.status === 200 && source.json?.email === victims[0].email,
    { attacks: attacks.map(([n, r]) => ({ attack: n, status: r.status })), untouched_source_status: source.status });

  // 3. rotation without downtime -----------------------------------------------------------------
  const seeded = [];
  for (let b = 0; b < 20; b++) {
    const rows = [0, 1, 2, 3, 4].map((i) => fakeCustomer(`${run}-s${b}-${i}`, b * 5 + i));
    const r = await create(rows);
    if (r.status === 201) seeded.push({ batch: r.json.batch_id, rows });
  }
  const before = await call('GET', '/keys');
  const load = { reads: 0, writes: 0, errors: [], during: 0 };
  let rotating = true;
  let jobRunning = false;
  const readers = [0, 1, 2].map(async (w) => {
    let i = w;
    while (rotating) {
      const s = seeded[i++ % seeded.length];
      const p = s.rows[i % s.rows.length];
      try {
        const r = await get(p.id);
        load.reads++;
        if (jobRunning) load.during++;
        if (r.status !== 200 || r.json.email !== p.email) load.errors.push({ read: p.id, status: r.status });
      } catch (e) {
        load.errors.push({ read: p.id, error: String(e?.message ?? e) });
      }
    }
  });
  const writer = (async () => {
    let n = 0;
    while (rotating) {
      const rows = [0, 1].map((i) => fakeCustomer(`${run}-w${n}-${i}`, n * 2 + i));
      n++;
      let r;
      try {
        r = await create(rows);
      } catch (e) {
        load.errors.push({ write: n, error: String(e?.message ?? e) });
        continue;
      }
      load.writes++;
      if (jobRunning) load.during++;
      if (r.status !== 201) { load.errors.push({ write: n, status: r.status }); continue; }
      seeded.push({ batch: r.json.batch_id, rows });
      await sleep(10);
    }
  })();
  await sleep(100);
  const started = await call('POST', '/rotate', { drop_old: true, delay_ms: 15 });
  jobRunning = started.status === 202;
  let job = started.json;
  const deadline = Date.now() + 60000;
  while (jobRunning && Date.now() < deadline) {
    await sleep(50);
    job = (await call('GET', '/rotate')).json;
    if (job?.state !== 'running') break;
  }
  jobRunning = false;
  await sleep(100);
  rotating = false;
  await Promise.all([...readers, writer]);
  const after = await call('GET', '/keys');
  let readBack = 0;
  const readErrors = [];
  for (const s of seeded) {
    const r = await call('GET', `/batches/${s.batch}`);
    if (r.status !== 200) { readErrors.push({ batch: s.batch, status: r.status }); continue; }
    const byId = new Map(r.json.rows.map((x) => [x.id, x]));
    for (const p of s.rows) {
      if (JSON.stringify(byId.get(p.id)) === JSON.stringify(p)) readBack++;
      else readErrors.push({ row: p.id });
    }
  }
  const oldKid = before.json?.primary;
  const byKid = after.json?.data_keys_by_kid ?? {};
  const expectedRows = seeded.reduce((n, s) => n + s.rows.length, 0);
  check('rotation without downtime',
    started.status === 202 && job?.state === 'done' && job.failed === 0 && job.remaining === 0 && job.rewrapped > 0 &&
      job.dropped.includes(oldKid) && after.json?.primary === job.new_kid && !(oldKid in byKid) &&
      load.errors.length === 0 && load.during > 0 && readErrors.length === 0 && readBack === expectedRows,
    {
      job: job && { state: job.state, new_kid: job.new_kid, rewrapped: job.rewrapped, failed: job.failed, remaining: job.remaining, orphaned: job.orphaned, dropped: job.dropped, passes: job.passes, duration_ms: job.duration_ms, error: job.error },
      old_kid: oldKid,
      data_keys_by_kid_after: byKid,
      load: { reads: load.reads, writes: load.writes, requests_while_job_ran: load.during, errors: load.errors.slice(0, 5) },
      read_back_after_old_key_dropped: `${readBack}/${expectedRows}`,
      read_errors: readErrors.slice(0, 5),
    });

  // 4. batch overhead < 5% -----------------------------------------------------------------------
  const big = Array.from({ length: 1000 }, (_, i) => fakeCustomer(`${run}-b${i}`, i));
  const k0 = await call('GET', '/keys');
  const bb = await create(big);
  const k1 = await call('GET', '/keys');
  const count = (k) => Object.values(k.json?.data_keys_by_kid ?? {}).reduce((a, b) => a + b, 0);
  const s = bb.json ?? {};
  const spot = bb.status === 201 ? await get(big[777].id) : null;
  check('batch overhead < 5%',
    bb.status === 201 && s.data_keys === 1 && count(k1) - count(k0) === 1 && s.overhead_vs_baseline < 0.05 &&
      spot?.status === 200 && spot.json.ssn === big[777].ssn,
    {
      rows: s.rows, fields: s.fields, data_keys_added: count(k1) - count(k0),
      plaintext_bytes: s.plaintext_bytes, stored_bytes: s.stored_bytes, classical_aes_gcm_bytes: s.baseline_bytes,
      overhead_vs_classical: s.overhead_vs_baseline, per_field_seal_bytes_for_comparison: s.per_field_seal_bytes,
      seal_ms: s.seal_ms, wrap_ms: s.wrap_ms, classical_ms: s.baseline_ms,
      definition: 'stored bytes (fields + one data-key record) vs the same fields under classical AES-256-GCM (nonce + tag, no PQ key wrap)',
    });

  return { checks };
}
