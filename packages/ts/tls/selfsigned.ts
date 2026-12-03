// Throwaway self-signed Ed25519 certificate for tests and the uc6 demo. Not for production: real
// servers load a CA-issued key and certificate. Only DER encoding happens here; the key pair and the
// signature come from node:crypto.
import crypto from 'node:crypto';
import net from 'node:net';

function len(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const b: number[] = [];
  for (let x = n; x > 0; x >>= 8) b.unshift(x & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
}
const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...p: Buffer[]) => tlv(0x30, ...p);
function oid(s: string): Buffer {
  const a = s.split('.').map(Number);
  const out = [40 * a[0] + a[1]];
  for (const v of a.slice(2)) {
    const b = [v & 0x7f];
    for (let x = v >> 7; x > 0; x >>= 7) b.unshift(0x80 | (x & 0x7f));
    out.push(...b);
  }
  return tlv(0x06, Buffer.from(out));
}
function utcTime(d: Date): Buffer {
  const p = (n: number) => String(n).padStart(2, '0');
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, 'ascii'));
}
function ipBytes(ip: string): Buffer {
  if (net.isIPv4(ip)) return Buffer.from(ip.split('.').map(Number));
  throw new Error(`selfSigned: unsupported IP ${ip}`);
}
const pem = (label: string, der: Buffer) =>
  `-----BEGIN ${label}-----\n${der.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END ${label}-----\n`;

export interface SelfSigned {
  key: string; // PKCS#8 PEM
  cert: string; // X.509 PEM
  fingerprint256: string;
}

/** A fresh Ed25519 key and a self-signed certificate for `names` (DNS names or IPv4 addresses). */
export function selfSigned(names: string[], { days = 7 }: { days?: number } = {}): SelfSigned {
  if (!names.length) throw new Error('selfSigned: at least one name');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const ed25519 = seq(oid('1.3.101.112'));
  const name = seq(tlv(0x31, seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(names[0], 'utf8')))));
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x40; // positive, no leading zero
  const now = Date.now();
  const san = seq(...names.map((n) => (net.isIP(n) ? tlv(0x87, ipBytes(n)) : tlv(0x82, Buffer.from(n, 'ascii')))));
  const serverAuth = seq(oid('1.3.6.1.5.5.7.3.1'));
  const exts = tlv(0xa3, seq(
    seq(oid('2.5.29.17'), tlv(0x04, san)),
    seq(oid('2.5.29.37'), tlv(0x04, serverAuth)),
  ));
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, serial),
    ed25519,
    name,
    seq(utcTime(new Date(now - 60_000)), utcTime(new Date(now + days * 86_400_000))),
    name,
    publicKey.export({ type: 'spki', format: 'der' }),
    exts,
  );
  const sig = crypto.sign(null, tbs, privateKey);
  const der = seq(tbs, ed25519, tlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const x = new crypto.X509Certificate(der); // parses it back: a malformed certificate throws here
  return {
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    cert: pem('CERTIFICATE', der),
    fingerprint256: x.fingerprint256,
  };
}
