// pql.tls: hybrid post-quantum TLS 1.3 for Node (node:crypto / OpenSSL >= 3.5 does all the crypto).
//
//   tls.createServer(pql.tls.serverOptions({ key, cert }))      // X25519MLKEM768 only
//   tls.connect(pql.tls.clientConfig({ host, ca }))             // X25519MLKEM768 only
//
// Key exchange is X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem, codepoint 0x11EC) and TLS 1.3 is the
// minimum, because hybrid groups only exist in TLS 1.3.
//
// Fallback flag: `fallback: true` also allows classical X25519, for peers that do not speak
// X25519MLKEM768 yet. It is off by default: a peer that cannot do the hybrid group fails the
// handshake (fail closed). With fallback on, the hybrid group is still preferred whenever both
// sides support it; fallback only changes what happens with a classical-only peer.
//
// FIPS mode (pql.fips): X25519 is not FIPS-approved, so the helpers use SecP256r1MLKEM768 (0x11EB,
// ML-KEM-768 + P-256) instead, and secp256r1 as the fallback group. They throw PQLError if the engine
// cannot do SecP256r1MLKEM768.
//
// Negotiated group: negotiatedGroup(socket) reports it. Node only exposes it on client sockets, so
// server sockets must be created with accept(), which reads the group from the ServerHello this
// server writes (TLS 1.3 sends ServerHello in the clear; nothing is decrypted or computed).
import tls from 'node:tls';
import { Duplex } from 'node:stream';
import { PQLError } from '../errors.ts';
import { isOn as fipsOn } from '../fips/internal.ts';

/** The hybrid group PQL turns on (IANA TLS Supported Groups 0x11EC). */
export const HYBRID_GROUP = 'X25519MLKEM768';
/** The classical group allowed only when the fallback flag is set. */
export const FALLBACK_GROUP = 'X25519';

/** The hybrid group used in FIPS mode (IANA 0x11EB): ML-KEM-768 + P-256, both FIPS-approved. */
export const FIPS_HYBRID_GROUP = 'SecP256r1MLKEM768';
/** The classical group the fallback flag allows in FIPS mode. */
export const FIPS_FALLBACK_GROUP = 'secp256r1';

/** IANA TLS Supported Groups codepoints this module can name. */
export const GROUP_NAMES: Readonly<Record<number, string>> = Object.freeze({
  0x0017: 'secp256r1',
  0x0018: 'secp384r1',
  0x0019: 'secp521r1',
  0x001d: 'X25519',
  0x001e: 'X448',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ec: 'X25519MLKEM768',
  0x11ed: 'SecP384r1MLKEM1024',
});

export interface HybridOptions {
  /** Also allow classical X25519 when the peer has no X25519MLKEM768. Default false (fail closed). */
  fallback?: boolean;
}

const TLS13 = 'TLSv1.3';

function fallbackOf(opts: HybridOptions): boolean {
  const f = opts.fallback;
  if (f === undefined) return false;
  if (typeof f !== 'boolean') throw new PQLError('pql: tls fallback must be a boolean');
  return f;
}

/**
 * The OpenSSL group list for these options, most preferred first. With fallback the two groups are
 * separate tuples ("/", OpenSSL >= 3.5): a server then picks X25519MLKEM768 whenever the client
 * supports it, with a HelloRetryRequest if needed, instead of taking a client's X25519 key share
 * just because the client listed X25519 first (":" in one tuple would allow that downgrade).
 */
export function groups(opts: HybridOptions = {}): string {
  const fallback = fallbackOf(opts);
  if (fipsOn()) {
    requireFipsGroup();
    return fallback ? `${FIPS_HYBRID_GROUP}/${FIPS_FALLBACK_GROUP}` : FIPS_HYBRID_GROUP;
  }
  return fallback ? `${HYBRID_GROUP}/${FALLBACK_GROUP}` : HYBRID_GROUP;
}

let fipsGroupOk: boolean | undefined;
function requireFipsGroup(): void {
  if (fipsGroupOk === undefined) {
    try {
      tls.createSecureContext({ ecdhCurve: FIPS_HYBRID_GROUP, minVersion: TLS13 });
      fipsGroupOk = true;
    } catch {
      fipsGroupOk = false;
    }
  }
  if (!fipsGroupOk) throw new PQLError(`pql: FIPS mode needs the ${FIPS_HYBRID_GROUP} TLS group, which this engine does not offer (X25519MLKEM768 is not FIPS-approved)`);
}

function hybrid<T extends tls.SecureContextOptions & { minVersion?: tls.SecureVersion; maxVersion?: tls.SecureVersion }>(
  opts: T & HybridOptions,
  what: string,
): T {
  if (opts === null || typeof opts !== 'object') throw new PQLError(`pql: ${what} options must be an object`);
  const { fallback: _f, ...rest } = opts;
  const g = groups(opts);
  // A prebuilt secureContext (or one handed back per-connection by SNICallback) makes Node ignore
  // ecdhCurve and minVersion, so the handshake would run on OpenSSL's default groups. Refuse both:
  // build the context from the returned options instead, e.g. tls.createSecureContext(serverOptions(...)).
  const r = rest as { secureContext?: unknown; SNICallback?: unknown };
  if (r.secureContext !== undefined) {
    throw new PQLError(`pql: ${what} cannot enforce the key-exchange groups of a prebuilt secureContext; build it from these options`);
  }
  if (r.SNICallback !== undefined) {
    throw new PQLError(`pql: ${what} cannot enforce the key-exchange groups of contexts returned by SNICallback`);
  }
  if (rest.ecdhCurve !== undefined) throw new PQLError(`pql: ${what} sets the key-exchange groups; do not pass ecdhCurve`);
  if (rest.minVersion !== undefined && rest.minVersion !== TLS13) throw new PQLError(`pql: ${what} requires minVersion TLSv1.3`);
  if (rest.maxVersion !== undefined && rest.maxVersion !== TLS13) throw new PQLError(`pql: ${what} requires maxVersion TLSv1.3`);
  return { ...(rest as T), ecdhCurve: g, minVersion: TLS13 };
}

/** Options for tls.createServer / tls.createSecureContext / https.createServer / accept(). */
export function serverOptions(opts: tls.TlsOptions & HybridOptions = {}): tls.TlsOptions {
  return hybrid(opts, 'tls.serverOptions');
}

/** Options for tls.connect / https.request. Certificate checking stays on (Node's default). */
export function clientConfig(opts: tls.ConnectionOptions & HybridOptions = {}): tls.ConnectionOptions {
  if (opts && (opts as tls.ConnectionOptions).rejectUnauthorized === false) {
    throw new PQLError('pql: tls.clientConfig does not turn off certificate checking');
  }
  return hybrid(opts, 'tls.clientConfig');
}

// --- negotiated group ---------------------------------------------------------------------------

const observers = new WeakMap<tls.TLSSocket, ServerHelloObserver>();

/**
 * The key-exchange group of a finished TLS 1.3 handshake, e.g. "X25519MLKEM768", or null when it
 * is not known (handshake not done, not TLS 1.3, or a server socket not created with accept()).
 */
export function negotiatedGroup(socket: tls.TLSSocket): string | null {
  const obs = observers.get(socket);
  if (obs) return socket.encrypted && obs.group ? obs.group : null;
  const info = socket.getEphemeralKeyInfo?.();
  if (!info || typeof info !== 'object' || typeof (info as { name?: unknown }).name !== 'string') return null;
  const name = (info as { name: string }).name;
  return name === 'X25519' || name === 'x25519' ? 'X25519' : name;
}

const HRR_RANDOM = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');
const MAX_OBSERVED = 64 * 1024;

/**
 * Reads the selected group out of the server's own outgoing TLS records: the key_share extension of
 * the (last) ServerHello. A HelloRetryRequest is skipped; the real ServerHello after it wins.
 * Exported for tests.
 */
export class ServerHelloObserver {
  group: string | null = null;
  groupId: number | null = null;
  done = false;
  #rec = Buffer.alloc(0);
  #hs = Buffer.alloc(0);
  #seen = 0;

  feed(chunk: Buffer): void {
    if (this.done) return;
    this.#seen += chunk.length;
    if (this.#seen > MAX_OBSERVED) return this.#stop();
    this.#rec = Buffer.concat([this.#rec, chunk]);
    while (!this.done && this.#rec.length >= 5) {
      const type = this.#rec[0];
      const len = this.#rec.readUInt16BE(3);
      if (this.#rec.length < 5 + len) return;
      const body = this.#rec.subarray(5, 5 + len);
      this.#rec = this.#rec.subarray(5 + len);
      if (type === 0x14) continue; // middlebox-compat ChangeCipherSpec
      if (type !== 0x16) return this.#stop(); // encrypted or alert: no plaintext ServerHello left
      this.#hs = Buffer.concat([this.#hs, body]);
      this.#messages();
    }
  }

  #stop(): void {
    this.done = true;
    this.#rec = Buffer.alloc(0);
    this.#hs = Buffer.alloc(0);
  }

  #messages(): void {
    while (!this.done && this.#hs.length >= 4) {
      const len = this.#hs.readUIntBE(1, 3);
      if (this.#hs.length < 4 + len) return;
      const type = this.#hs[0];
      const msg = this.#hs.subarray(4, 4 + len);
      this.#hs = this.#hs.subarray(4 + len);
      if (type !== 0x02) return this.#stop(); // not a ServerHello: nothing more to learn
      const r = parseServerHello(msg);
      if (!r) return this.#stop();
      if (r.hrr) continue; // HelloRetryRequest: the real ServerHello follows
      this.groupId = r.group;
      this.group = r.group === null ? null : (GROUP_NAMES[r.group] ?? `0x${r.group.toString(16).padStart(4, '0')}`);
      return this.#stop();
    }
  }
}

/** Parses a ServerHello body. Returns the key_share group (null if absent) or null when malformed. */
export function parseServerHello(msg: Buffer): { hrr: boolean; group: number | null } | null {
  let p = 2 + 32; // legacy_version, random
  if (msg.length < p + 1) return null;
  const hrr = msg.subarray(2, 34).equals(HRR_RANDOM);
  p += 1 + msg[p]; // legacy_session_id_echo
  p += 2 + 1; // cipher_suite, legacy_compression_method
  if (msg.length < p + 2) return null;
  const end = p + 2 + msg.readUInt16BE(p);
  if (end !== msg.length) return null;
  p += 2;
  let group: number | null = null;
  let tls13 = false;
  while (p + 4 <= end) {
    const type = msg.readUInt16BE(p);
    const len = msg.readUInt16BE(p + 2);
    const data = msg.subarray(p + 4, p + 4 + len);
    if (data.length !== len) return null;
    if (type === 0x002b && len === 2 && data.readUInt16BE(0) === 0x0304) tls13 = true; // supported_versions
    if (type === 0x0033 && len >= 2) group = data.readUInt16BE(0); // key_share
    p += 4 + len;
  }
  if (p !== end) return null;
  return { hrr, group: tls13 ? group : null };
}

/** A pass-through Duplex over the raw transport that shows every outgoing byte to the observer. */
class Tap extends Duplex {
  #raw: Duplex;
  #obs: ServerHelloObserver;

  constructor(raw: Duplex, obs: ServerHelloObserver, head?: Buffer) {
    super();
    this.#raw = raw;
    this.#obs = obs;
    if (head && head.length) this.push(head);
    raw.on('data', (d: Buffer) => { if (!this.push(d)) raw.pause(); });
    raw.on('end', () => this.push(null));
    raw.on('error', (e: Error) => this.destroy(e));
    raw.on('close', () => { if (!this.destroyed) this.destroy(); });
  }

  override _read(): void {
    this.#raw.resume();
  }

  override _write(chunk: Buffer, _enc: BufferEncoding, cb: (err?: Error | null) => void): void {
    this.#obs.feed(chunk);
    this.#raw.write(chunk, cb);
  }

  override _final(cb: (err?: Error | null) => void): void {
    this.#raw.end(cb);
  }

  override _destroy(err: Error | null, cb: (err?: Error | null) => void): void {
    this.#raw.destroy();
    cb(err);
  }
}

export interface AcceptOptions extends tls.TlsOptions {
  /** Abort a handshake that has not finished after this many ms. Default 10000. */
  handshakeTimeoutMs?: number;
}

/**
 * Wraps an accepted raw connection in a server-side TLSSocket whose negotiated group is known to
 * negotiatedGroup(). `options` should come from serverOptions(), or carry only a secureContext built
 * with tls.createSecureContext(serverOptions(...)); accept() itself does not enforce the groups. `head` is any bytes already read from `raw` (for example by a protocol sniffer).
 * Handshake errors are emitted as 'error' on the returned socket; the caller must handle them.
 */
export function accept(raw: Duplex, options: AcceptOptions, head?: Buffer): tls.TLSSocket {
  const { handshakeTimeoutMs = 10000, ...tlsOpts } = options;
  const obs = new ServerHelloObserver();
  const sock = new tls.TLSSocket(new Tap(raw, obs, head), { ...tlsOpts, isServer: true });
  observers.set(sock, obs);
  const timer = setTimeout(() => sock.destroy(new PQLError('pql: tls handshake timed out')), handshakeTimeoutMs);
  timer.unref?.();
  const clear = () => clearTimeout(timer);
  sock.once('secure', clear);
  sock.once('close', clear);
  return sock;
}
