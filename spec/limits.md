# PQL input limits v0

Normative. Every SDK (TS, Python, Go) and the `pql` CLI enforce exactly these limits, with the same
numbers, so an input that one SDK accepts is never rejected by another for size alone. The limits
exist so that no untrusted input can make PQL allocate, decode or hash an amount of data the caller
did not plan for, and so that no size computation can overflow.

Rules that apply to every row:

- **Check before work.** The length check runs before any decode, parse, allocation sized by the
  input, or crypto operation. For text, compare the length first; never decode and then measure.
- **Units.** Text limits count UTF-8 bytes. (A string whose UTF-16 length or code-point count is
  already over the limit is over it in UTF-8 bytes too, so implementations may check that first.)
  Binary limits count bytes. `KiB` = 1024 bytes, `MiB` = 1024 KiB.
- **Fail closed, same error.** An input over its limit fails with the module's normal error (for
  `open`, the single open error of [envelope.md](envelope.md) §3), never a different exception type.
- **Files.** When an SDK reads a file or stream for one of these inputs, it reads at most limit + 1
  bytes and fails if it got more. It never reads the whole file first.
- **Nesting.** A JSON input nested too deeply for the parser fails with the module's normal error,
  not a parser-specific exception (for example Python's `RecursionError`).
- **Size arithmetic cannot overflow.** Output sizes are computed so that no intermediate value
  exceeds the input length (for example base64 decode size `n / 4 * 3 + (n % 4) * 3 / 4`), or are
  guarded by an explicit bound before the addition.

## Limits

| Input | Maximum | Where |
|---|---|---|
| `seal` / `seal_batch` plaintext | `MAX_PLAINTEXT` = 64 MiB (67 108 864 bytes) | seal side. Larger data uses `stream` |
| `PQL1` envelope | the suite's minimum length + `MAX_PLAINTEXT` (envelope.md §1) | `open`, step 3, right after the suite id is read |
| `pql1.` text | `5 + ceil(4 * (1740 + MAX_PLAINTEXT) / 3)` = 89 480 811 characters (unpadded base64url, envelope.md §4) | before base64 decode; the decoded envelope is then checked per suite |
| `seal_batch` field | `FIELD_OVERHEAD + MAX_PLAINTEXT` | `Opener.open` |
| `pqlg.` text | `5 + ceil(4 * 4738 / 3)` = 6 323 characters (the largest suite) | before base64 decode; the decoded signature must then be exactly its suite's length (envelope.md §5) |
| keyset JSON | 1 MiB | `keyset.load`, `LoadFile` |
| token (compact JWS) | 64 KiB | `tokens.check`, `reference_key` |
| webhook signature header | 8 KiB | `Verifier.verify`, before the regex/parse |
| webhook body | no PQL limit: the caller's HTTP server bounds it | the signed-message length sum is guarded against overflow |
| legacy JWKS JSON | 1 MiB | `loadJwks` / `load_jwks` / `LoadJWKS` |
| legacy JWT | 64 KiB | `verifyJwt` / `verify_jwt` / `VerifyJwt` |
| legacy RSA key | modulus 2048 to 8192 bits; public exponent odd, 3 ≤ e ≤ 2^31 − 1 | `loadJwks` |
| audit call JSON | 512 KiB | `parseCall` / `parse_call` / `ParseCall` (the 65 536-byte `args` rule still applies) |
| audit log line | 1 MiB per line | audit `verify`, and `pql audit verify` |
| policy YAML | 64 KiB | `policy.load` / `Load` / `LoadFile` |
| `pql` CLI file or stdin input | the limit of the input type it reads | `pql open`, `pql verify`, `pql keys`, `pql audit verify` |

`stream` already has fixed limits (64 KiB chunks, at most 2^32 − 1 chunks) and is unchanged.
The TLS ServerHello observer keeps its 64 KiB cap.

## Why these numbers

Each limit is far above anything PQL itself produces (a PQL-HIGH public keyset is about 6 KiB per
key, a token about 5 KiB, a `pqlg.` text exactly 4 523 to 6 323 characters) and far below what
would let a single request exhaust memory. `MAX_PLAINTEXT` bounds in-memory `seal`; `stream` has
no total limit for large data.
