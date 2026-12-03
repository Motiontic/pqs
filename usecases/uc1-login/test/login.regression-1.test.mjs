// Regression: ISSUE-001 — an oversized POST body got an empty reply (socket destroyed) instead of 413
// Found by /qa on 2026-12-04
// Report: .loops run proof/qa/qa.md (L05 QA)
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createLoginService } from '../login.js';

test('POST /login with a body over 4 KB gets a 413 JSON reply', async () => {
  const srv = createLoginService().listen(0, '127.0.0.1');
  await new Promise((r) => srv.once('listening', r));
  try {
    const { port } = srv.address();
    const r = await fetch(`http://127.0.0.1:${port}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'alice', password: 'x', pad: 'x'.repeat(6000) }),
    });
    assert.equal(r.status, 413);
    assert.deepEqual(await r.json(), { error: 'body too large' });
    // The service still answers afterwards.
    const h = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(h.status, 200);
  } finally {
    srv.close();
    srv.closeAllConnections?.();
  }
});
