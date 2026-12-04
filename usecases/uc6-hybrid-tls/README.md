# uc6: Hybrid TLS: Node server, Go client, X25519MLKEM768

Owner: L08-tls-hybrid. Status: active.

Services: `uc6-tls-server` (node, port 8601), `uc6-tls-client` (go, port 8602)

## What it shows
A Node server built with `pqlock.tls.serverOptions()` and a Go client built with pql
`tls.ClientConfig()` negotiate the hybrid post-quantum group **X25519MLKEM768** over TLS 1.3. The
server reports the group it negotiated on `GET /whoami` (over TLS).

## The fallback flag
Both SDKs take one flag. It is **off by default**, so a peer without X25519MLKEM768 fails the handshake.

| SDK  | strict (default)                          | fallback                                              |
|------|-------------------------------------------|-------------------------------------------------------|
| Node | `pqlock.tls.serverOptions({ key, cert })`    | `pqlock.tls.serverOptions({ key, cert, fallback: true })` |
| Go   | `pqltls.ClientConfig(base, pqltls.Options{})` | `pqltls.ClientConfig(base, pqltls.Options{Fallback: true})` |

With fallback on, X25519 is also allowed, but X25519MLKEM768 still wins whenever both sides have it.

The server runs both policies on one port and picks one by TLS server name:
`uc6-tls-server` gets strict and `fallback.uc6-tls-server` gets fallback. Any other name gets strict,
or fallback if `PQL_TLS_FALLBACK=1` is set.

## Endpoints
- server, plain HTTP: `/health`, `/cert` (the throwaway certificate, PEM)
- server, TLS: `/whoami` returns `{ group, mode, protocol, cipher, servername }`
- client: `/health`, `/handshake?client=hybrid|fallback|classical&server=strict|fallback&n=1..50`.
  This returns the group the client saw, the server's `/whoami`, and handshake latency stats
  (min, median, p95, max, mean in ms over `n` handshakes). `classical` is a legacy X25519-only client
  that does not use PQL.

## Checks (scenario.mjs)
1. X25519MLKEM768 negotiated: the Go client and the Node server's `/whoami` both report it, over TLSv1.3.
2. Fallback off: a classical-only client is refused. This is the downgrade attack.
3. Fallback on: a classical-only client is accepted with X25519.
4. Fallback on: the hybrid group is still preferred.
5. Handshake latency is recorded. The check detail, and so `/report`, shows median and p95 over 20 handshakes for X25519MLKEM768 and for X25519.

## Demo-only trust
The server makes a throwaway self-signed Ed25519 certificate at start-up (never written to disk). The
client fetches it from `/cert` over the internal network and pins it as its only root. That is
trust-on-first-use, which is fine for this sandbox demo. Real clients pass a CA pool in `RootCAs` / `ca`.

## How the Node server knows the group
Node only exposes the negotiated group on client sockets. `pqlock.tls.accept()` wraps the accepted
connection and reads the `key_share` group out of the plaintext ServerHello that OpenSSL writes.
`pqlock.tls.negotiatedGroup(socket)` then returns it. Nothing is decrypted or computed.
