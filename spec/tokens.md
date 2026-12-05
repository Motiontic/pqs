# PQL tokens v0

Normative. Login/session tokens are JWS compact serialization (RFC 7515) signed with ML-DSA-65
(RFC 9964, JOSE `alg` `ML-DSA-65`). The keyset purpose is `token` ([keyset.md](keyset.md)).

## 1. Format

    token = b64u(header_json) "." b64u(claims_json) "." b64u(signature)
    header_json = {"alg":"ML-DSA-65","kid":"<b64u(kid)>","typ":"JWT"}
    signature   = ML-DSA-65.Sign(sk, ASCII(b64u(header_json) "." b64u(claims_json)), context = "")

`b64u` is unpadded base64url. The signature is 3309 bytes (4412 characters), so a bearer token is
about 4.6 KB: too big for a cookie. Use reference mode (§3) for browsers.

Required claims:
- `iss`: a non-empty string.
- `sub`: a string.
- `aud`: a non-empty string, or a non-empty array of non-empty strings.
- `iat` and `exp`: integer seconds since the epoch, within ±(2^53 − 1) so every SDK reads them
  exactly.
- `jti`: a non-empty string, unique per token.

`issue` refuses claims that break these rules, and `check` rejects a token whose claims break them.

## 2. `tokens.issue` / `tokens.check`

`issue(keyset, claims)` signs with the keyset's primary key and fills `iat`, `exp`, `jti` if absent.

`check(keyset, token, {iss, aud, now})` fails closed with one error type and returns claims only if
all of these hold:

1. Exactly three dot-separated parts, each canonical unpadded base64url; header and claims parse as
   JSON objects.
2. `alg` is exactly `ML-DSA-65`. `none`, `RS256`, `ES256` and everything else are rejected
   (`legacy.verifyJwt` is the only place classical algorithms are read, and only when the policy
   says `legacy: verify-only`, see suites.md §5).
   A `crit` header is rejected.
3. `kid` decodes to a kid of a `token` key in the keyset (any status).
4. The signature is 3309 bytes and verifies over the signing input exactly as received.
5. All required claims present and well-formed (§1); `iss` equals the expected issuer; the expected
   audience is `aud` or in `aud`. The expected issuer and audience are non-empty strings.
6. `now < exp + 60` and `iat <= now + 60` (60 s clock skew).

## 3. Reference mode (cookies)

    cookie value = "pqlr." || b64u(id)            # id = 32 random bytes from the engine CSPRNG
    server store : key = SHA-256(id), value = the full signed token, TTL = exp - now

The server stores the signed token, not the id, so a leaked store does not yield usable cookie values.
On a request: parse the cookie (reject anything not matching the shape), look up SHA-256(id), then run
the full `check` on the stored token; storage is never trusted on its own. Logout deletes the entry.
The cookie is `HttpOnly; Secure; SameSite=Lax` and is ~49 bytes.

## 4. Vectors

`spec/vectors/tokens.json`: one valid token checked at a fixed `now`, and negatives: `alg: none`,
`alg: RS256`, edited payload, truncated or flipped signature, unknown kid, expired, wrong audience,
wrong issuer, wrong shape.
