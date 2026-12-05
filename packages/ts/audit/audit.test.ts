import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PQLError, PQLVerifyError } from '../errors.ts';
import * as keyset from '../keyset/index.ts';
import * as audit from './index.ts';

const agentKs = keyset.create('sign');
const agentPub = keyset.toPublic(agentKs);
const otherKs = keyset.create('sign');
const logKs = keyset.create('sign');
const logPub = keyset.toPublic(logKs);
const NOW = 1_800_000_000_000;
const U = { unanchored: true } as const;

const keysFor = (a: string) => (a === 'agent-1' ? agentPub : null);
const reason = (f: () => unknown): string => {
  try {
    f();
    return 'accepted';
  } catch (e) {
    assert.ok(e instanceof audit.CallError, String(e));
    assert.ok(e instanceof PQLVerifyError);
    return e.reason;
  }
};

test('signed call verifies once; a replay is refused', () => {
  const c = audit.signCall(agentKs, { agent: 'agent-1', tool: 'add', args: { a: 1, b: 2 }, now: NOW });
  assert.equal(c.args, '{"a":1,"b":2}');
  assert.equal(c.args_sha256, crypto.createHash('sha256').update(c.args).digest('hex'));
  assert.match(c.nonce, /^[0-9a-f]{32}$/);
  const replay = new audit.ReplayCache();
  const got = audit.verifyCall(JSON.stringify(c), { keysFor, now: NOW, replay });
  assert.deepEqual(got, c);
  assert.equal(reason(() => audit.verifyCall(c, { keysFor, now: NOW, replay })), 'replay');
});

test('edited, forged, unknown-agent, stale and malformed calls are refused with the right reason', () => {
  const c = audit.signCall(agentKs, { agent: 'agent-1', tool: 'add', args: '{"a":1,"b":2}', now: NOW });
  const v = (x: unknown, now = NOW) => reason(() => audit.verifyCall(x, { keysFor, now, replay: new audit.ReplayCache() }));
  const args = '{"a":9}';
  const cases: Array<[string, unknown, string]> = [
    ['edited args', { ...c, args: '{"a":1,"b":3}' }, 'args'],
    ['edited args and hash', { ...c, args, args_sha256: crypto.createHash('sha256').update(args).digest('hex') }, 'signature'],
    ['edited tool', { ...c, tool: 'delete' }, 'signature'],
    ['edited ts', { ...c, ts: c.ts + 1 }, 'signature'],
    ['other agent id', { ...c, agent: 'agent-2' }, 'agent'],
    ['forged with another key', audit.signCall(otherKs, { agent: 'agent-1', tool: 'add', args: '{}', now: NOW }), 'signature'],
    ['unsigned', (({ sig: _s, ...rest }) => rest)(c), 'malformed'],
    ['empty sig', { ...c, sig: '' }, 'malformed'],
    ['garbage sig', { ...c, sig: 'pqlg.AAAA' }, 'signature'],
    ['extra member', { ...c, extra: 1 }, 'malformed'],
    ['ts string', { ...c, ts: String(c.ts) }, 'malformed'],
    ['newline in tool', { ...c, tool: 'add\nx' }, 'malformed'],
    ['bad version', { ...c, v: 'pql-call/v1' }, 'malformed'],
    ['array', [], 'malformed'],
    ['null', null, 'malformed'],
    ['not json', '{', 'malformed'],
    ['ts written as 1.8e12', JSON.stringify(c).replace(`"ts":${c.ts}`, '"ts":1.8e12'), 'malformed'],
  ];
  for (const [name, x, want] of cases) assert.equal(v(x), want, name);
  assert.equal(v(c, NOW + 121_000), 'stale');
  assert.equal(v(c, NOW - 121_000), 'stale');
  assert.equal(v(c, NOW + 119_000), 'accepted');
});

test('a refused call never enters the replay cache; expired entries are dropped', () => {
  const c = audit.signCall(agentKs, { agent: 'agent-1', tool: 'echo', args: '"x"', now: NOW });
  const replay = new audit.ReplayCache();
  assert.equal(reason(() => audit.verifyCall({ ...c, args: '"y"' }, { keysFor, now: NOW, replay })), 'args');
  assert.equal(replay.size, 0);
  audit.verifyCall(c, { keysFor, now: NOW, replay });
  const later = NOW + 600_000;
  audit.verifyCall(audit.signCall(agentKs, { agent: 'agent-1', tool: 'echo', args: '"z"', now: later }), { keysFor, now: later, replay });
  assert.equal(replay.size, 1);
});

test('signCall rejects bad input', () => {
  assert.throws(() => audit.signCall(agentKs, { agent: 'a b', tool: 't', args: '{}' }), PQLError);
  assert.throws(() => audit.signCall(agentKs, { agent: 'a', tool: 't', args: 'x'.repeat(65537) }), PQLError);
  assert.throws(() => audit.signCall(agentKs, { agent: 'a', tool: 't', args: '\ud800' }), PQLError);
  assert.throws(() => audit.signCall(keyset.create('seal'), { agent: 'a', tool: 't', args: '{}' }), PQLError);
  assert.throws(() => audit.signCall(agentPub, { agent: 'a', tool: 't', args: '{}' }), PQLError);
});

function makeLog(n: number): audit.AuditLog {
  const log = new audit.AuditLog(logKs);
  for (let i = 0; i < n; i++) log.append({ i, decision: i % 2 ? 'refused' : 'accepted' }, NOW + i);
  return log;
}

test('a written log verifies, with and without an anchor', () => {
  const log = makeLog(4);
  const r = audit.verify(logPub, log.text(), { length: 4, head: log.head });
  assert.deepEqual(r, { ok: true, entries: 4, head: log.head, firstBad: -1 });
  assert.deepEqual(audit.verify(logPub, '', { length: 0, head: audit.ZERO_HASH }), { ok: true, entries: 0, head: audit.ZERO_HASH, firstBad: -1 });
  assert.equal(audit.verify(logPub, Buffer.from(log.text()), U).ok, true);
  // The functional append continues the same chain.
  const more = audit.append(logKs, log.text(), 'tail', NOW);
  const r2 = audit.verify(logPub, more, U);
  assert.equal(r2.ok, true);
  assert.equal(r2.entries, 5);
  assert.equal(audit.verify(logPub, audit.append(logKs, '', 'first'), U).entries, 1);
});

test('verify reports the first bad entry and why', () => {
  const text = makeLog(5).text();
  const lines = text.trimEnd().split('\n');
  const join = (ls: string[]) => ls.join('\n') + '\n';
  const edit = (i: number, f: (e: Record<string, unknown>) => void) => {
    const ls = [...lines];
    const e = JSON.parse(ls[i]);
    f(e);
    ls[i] = JSON.stringify(e);
    return join(ls);
  };
  const full = { length: 5, head: JSON.parse(lines[4]).hash as string };
  const cases: Array<[string, string, number, string, audit.Anchor?]> = [
    ['edited event', edit(2, (e) => { e.event = '{"i":2,"decision":"refused"}'; }), 2, 'hash'],
    ['edited event, rehashed', edit(2, (e) => {
      e.event = 'x';
      e.hash = crypto.createHash('sha256').update(audit.entryMessage(e.seq as number, e.ts as number, e.prev as string, 'x')).digest('hex');
    }), 2, 'signature'],
    ['ts backwards', edit(3, (e) => { e.ts = 1; }), 3, 'ts'],
    ['bad prev', edit(1, (e) => { e.prev = audit.ZERO_HASH; }), 1, 'chain'],
    ['bad seq', edit(4, (e) => { e.seq = 9; }), 4, 'seq'],
    ['extra member', edit(0, (e) => { e.x = 1; }), 0, 'malformed'],
    ['seq written as 1.0', join(lines.map((l, i) => (i === 1 ? l.replace('"seq":1,', '"seq":1.0,') : l))), 1, 'malformed'],
    ['deleted entry', join([lines[0], ...lines.slice(2)]), 1, 'seq'],
    ['swapped', join([lines[0], lines[2], lines[1], lines[3], lines[4]]), 1, 'seq'],
    ['blank line', lines[0] + '\n\n' + join(lines.slice(1)), 1, 'malformed'],
    ['truncated, length anchor', join(lines.slice(0, 3)), 3, 'length', full],
    ['truncated, head anchor', join(lines.slice(0, 3)), 2, 'head', { length: 3, head: 'ab'.repeat(32) }],
  ];
  for (const [name, log, firstBad, why, anchor] of cases) {
    const r = audit.verify(logPub, log, anchor ?? U);
    assert.equal(r.ok, false, name);
    assert.equal(r.firstBad, firstBad, name);
    assert.equal(!r.ok && r.reason, why, name);
  }
  assert.equal(audit.verify(logPub, join(lines.slice(0, 3)), U).ok, true, 'truncation without an anchor is not detectable');
  assert.equal(audit.verify(logPub, text, full).ok, true);
  const wrongKey = audit.verify(agentPub, text, U);
  assert.equal(wrongKey.ok === false && wrongKey.firstBad === 0 && wrongKey.reason, 'signature');
  assert.throws(() => audit.verify(keyset.create('seal'), text, U), PQLError);
  const forged = new audit.AuditLog(otherKs);
  forged.append('evil');
  const fr = audit.verify(logPub, forged.text(), U);
  assert.equal(!fr.ok && fr.reason, 'signature');
});

test('call JSON: MAX_AUDIT_CALL_BYTES accepted, one byte more refused as malformed before parsing', () => {
  const c = audit.signCall(agentKs, { agent: 'agent-1', tool: 'add', args: { a: 1 }, now: NOW });
  const text = JSON.stringify(c);
  const at = text + ' '.repeat(audit.MAX_AUDIT_CALL_BYTES - text.length);
  assert.deepEqual(audit.parseCall(at), c);
  assert.equal(reason(() => audit.verifyCall(at, { keysFor, now: NOW, replay: new audit.ReplayCache() })), 'accepted');
  assert.equal(reason(() => audit.parseCall(at + ' ')), 'malformed');
  assert.equal(reason(() => audit.verifyCall(at + ' ', { keysFor, now: NOW, replay: new audit.ReplayCache() })), 'malformed');
});

test('audit log: a line of MAX_AUDIT_LINE_BYTES verifies, one byte more is malformed', () => {
  const log = new audit.AuditLog(logKs);
  log.append({ event: 'login' }, NOW);
  const line = log.text().slice(0, -1);
  const at = line + ' '.repeat(audit.MAX_AUDIT_LINE_BYTES - line.length);
  assert.equal(audit.verify(logPub, at + '\n', U).ok, true);
  const r = audit.verify(logPub, at + ' \n', U);
  assert.equal(r.ok, false);
  assert.equal(r.firstBad, 0);
  assert.equal((r as { reason: string }).reason, 'malformed');
  assert.throws(() => audit.append(logKs, at + ' \n', 'next', NOW), PQLError);
});

test('audit writers never produce a line that verify rejects', () => {
  const max = audit.MAX_AUDIT_LINE_BYTES;
  const log = new audit.AuditLog(logKs);
  assert.throws(() => log.append('x'.repeat(max + 1)), PQLError);
  assert.throws(() => log.append('x'.repeat(max - 100)), PQLError); // the event fits, the signed line would not
  assert.throws(() => audit.append(logKs, '', 'x'.repeat(max - 100)), PQLError);
  log.append('ok');
  assert.equal(log.length, 1);
  assert.equal(audit.verify(logPub, log.text(), { length: log.length, head: log.head }).ok, true);
});

test('verifyCall needs a replay cache; log verify needs an anchor or an explicit unanchored', () => {
  const c = audit.signCall(agentKs, { agent: 'agent-1', tool: 'add', args: '1', now: NOW });
  assert.throws(() => audit.verifyCall(c, { keysFor, now: NOW } as never), PQLError);
  assert.throws(() => audit.verifyCall(c, { keysFor, now: NOW, replay: {} } as never), PQLError);
  const log = makeLog(2);
  const text = log.text();
  for (const bad of [undefined, {}, { length: 2 }, { head: log.head }, { length: -1, head: log.head }, { length: 2, head: 'x' },
    { unanchored: false }, { unanchored: 'yes' }, { unanchored: true, length: 2 }]) {
    assert.throws(() => audit.verify(logPub, text, bad as never), /anchor/, JSON.stringify(bad));
  }
  assert.equal(audit.verify(logPub, text, { length: 2, head: log.head }).ok, true);
  assert.equal(audit.verify(logPub, text, U).ok, true);
  // An empty log against an anchor that expects entries is a truncation.
  const r = audit.verify(logPub, '', { length: 2, head: log.head });
  assert.equal(!r.ok && r.reason, 'length');
});
