# PQL audit v0: signed tool calls and the hash-chained audit log

Owned by L09-agent-audit (`packages/*/audit`). The TypeScript, Python and Go `audit` modules all
implement this file; it lives here because `spec/` is outside this loop's folders (a later loop may
move it to `spec/audit.md`). Nothing here adds crypto: every signature is a PQL-DEFAULT `PQLG`
composite ML-DSA-65 + Ed25519 signature made with a `sign` keyset (`spec/envelope.md` §5), and
every hash is SHA-256. Strings are UTF-8; `\n` is the single byte `0x0a`; integers in messages are
written in decimal with no sign, no leading zeros and no fraction.

## 1. Signed tool call (`pql-call/v0`)

A call is a JSON object with exactly these members (no others):

| Member | Type | Rule |
|---|---|---|
| `v` | string | `"pql-call/v0"` |
| `agent` | string | agent id, `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` |
| `tool` | string | tool name, same pattern |
| `args` | string | the arguments as JSON text, at most 65536 UTF-8 bytes; the tool parses exactly this text |
| `args_sha256` | string | lowercase hex SHA-256 of the UTF-8 bytes of `args` |
| `nonce` | string | 32 lowercase hex characters (16 random bytes) |
| `ts` | integer | signing time, milliseconds since the Unix epoch, `0 <= ts <= 2^53 - 1` |
| `sig` | string | `"pqlg."` text form of the PQLG signature over the call message |

Arguments travel as text so no JSON canonicalization is needed: the hash is over the exact bytes.

    call message = "PQL-CALL v0\n" || agent || "\n" || tool || "\n" || args_sha256 || "\n"
                   || nonce || "\n" || dec(ts) || "\n"

The patterns exclude `\n`, so the message is unambiguous. The PQLG header binds the signer's kid.

**Verify** (the tool server) fails closed and refuses the call with one reason, checked in this order:

1. `malformed`: not an object with exactly the members above, of the right types and patterns.
2. `args`: `args_sha256` is not the SHA-256 of `args`.
3. `agent`: the verifier has no keyset for `agent` (each agent id maps to its own public sign keyset,
   so one agent's key cannot sign for another).
4. `signature`: the PQLG signature does not verify with that keyset.
5. `stale`: `|now - ts| > max_skew` (default 120000 ms).
6. `replay`: `(agent, nonce)` was already accepted inside the freshness window.

The nonce is recorded only after steps 1-5 pass, so unsigned and forged calls never fill the replay
cache. Entries older than the window are dropped: a call that old is already refused as `stale`.

## 2. Audit log (`pql-audit/v0`)

JSON Lines: one entry per line, each line a JSON object with exactly these members:

| Member | Type | Rule |
|---|---|---|
| `v` | string | `"pql-audit/v0"` |
| `seq` | integer | 0 for the first line, then +1 per line |
| `ts` | integer | milliseconds since the epoch; never less than the previous entry's `ts` |
| `prev` | string | `hash` of the previous entry; 64 `"0"` for `seq` 0 |
| `event` | string | the event, usually JSON text; opaque to the log |
| `hash` | string | lowercase hex SHA-256 of the entry message |
| `sig` | string | `"pqlg."` text form of the PQLG signature over the entry message |

    entry message = "PQL-AUDIT v0\n" || dec(seq) || "\n" || dec(ts) || "\n" || prev || "\n"
                    || hex(SHA-256(event)) || "\n"
    hash          = hex(SHA-256(entry message))

Every entry is signed with the log writer's sign keyset and chained to the one before it, so editing,
inserting, deleting or reordering an entry breaks verification at that entry or the next one.

**Verify** reads the lines in order (one final `\n` is allowed; an empty line elsewhere is an entry
that fails) and reports the **first bad entry** (0-based index) and a reason:

1. `malformed`: not a JSON object with exactly the members above and the right types.
2. `seq`: `seq` is not the line index.
3. `chain`: `prev` is not the previous entry's `hash`.
4. `ts`: `ts` went backwards.
5. `hash`: `hash` is not the hash of the recomputed entry message (the entry was edited).
6. `signature`: the signature does not verify with the log's public sign keyset.

A log that verifies proves its entries were written by the key holder, in this order. Dropping the
newest entries leaves a shorter log that still verifies, so callers that need to detect truncation
pass an anchor they kept elsewhere: the expected entry count (`length`: first bad entry = the
shorter of the two counts) and/or the expected last hash (`head`: first bad entry = the last one).

CLI: `pql audit verify -k PUBLIC_SIGN_KEYSET [--length N] [--head HEX] [LOG]` prints
`ok <entries> <head>` and exits 0, or prints `bad entry <index>: <reason>` and exits 1.
