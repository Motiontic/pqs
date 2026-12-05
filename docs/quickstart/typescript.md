# Quickstart: TypeScript (Node >= 26)

PQL for Node is plain TypeScript that Node runs directly (type stripping), on `node:crypto` with
OpenSSL >= 3.5. No native addons, no dependencies.

    npm install pqlock        # v0.2.0; in this repo: import from packages/ts/index.ts

The full program is [`docs/examples/quickstart.mts`](../examples/quickstart.mts).

## 1. Keys

```ts
import { keyset, seal, sign, tokens, PQLOpenError } from 'pqlock';

const sealKeys = keyset.create('seal');                              // PQL-DEFAULT
const privateJson = keyset.serialize(sealKeys, { secret: true });   // a secret: secret store only
const publicJson = keyset.serialize(keyset.toPublic(sealKeys));     // safe to hand to senders
```

A keyset has one purpose (`seal`, `sign` or `token`) and one or more keys, exactly one primary. The
JSON format is [spec/keyset.md](../../spec/keyset.md). Secrets never appear in `console.log`,
`JSON.stringify` or `util.inspect`; only `serialize(ks, { secret: true })` writes them.

## 2. Seal and open

```ts
const envelope = seal.seal(keyset.load(publicJson), Buffer.from('card 4242 4242 4242 4242'));
const text = seal.toText(envelope);                     // "pql1.…" for messages / JSON
const plaintext = seal.open(keyset.load(privateJson), text);
```

`open` takes bytes or text and throws `PQLOpenError`, and only that, on any failure: wrong key,
truncation, a flipped bit anywhere, a rewritten suite id. It never returns partial plaintext.

**Database fields: use `seal_batch`, not bare `seal`.** A `seal` envelope is not bound to where it
is stored, so someone who can write to the database can copy one row's envelope into another row
and it still opens. `seal_batch` binds each field to a context you give it (table, column, row id)
and refuses an empty context, so a moved field fails to open.

## 3. Sign and verify

```ts
const signKeys = keyset.create('sign');
const sig = sign.sign(signKeys, Buffer.from('release v0.1.0'));            // PQLG, 3388 bytes
sign.verify(keyset.toPublic(signKeys), Buffer.from('release v0.1.0'), sig); // true, or PQLVerifyError
```

## 4. Login tokens

```ts
const tokenKeys = keyset.create('token');
const token = tokens.issue(tokenKeys, { iss: 'https://login.example', sub: 'user-1', aud: 'api' });
const claims = tokens.check(keyset.toPublic(tokenKeys), token, { iss: 'https://login.example', aud: 'api' });
```

ML-DSA-65 tokens are ~4.6 KB, too big for a cookie: use reference mode (`tokens.issueReference`,
[spec/tokens.md](../../spec/tokens.md) §3) for browsers.

## 5. Choosing a suite

```ts
keyset.create('seal', { suite: 'PQL-HIGH' });   // ML-KEM-1024 + P-384
keyset.create('sign', { suite: 'PQL-CNSA' });   // ML-DSA-87 only
```

Pass the suite when you create a keyset. Token keysets are PQL-DEFAULT only in v0.2.

`keyset.add(ks)` without `{ suite }` adds a key of the primary key's suite, so a PQL-HIGH keyset
stays PQL-HIGH.

## 6. Run the tests

    make ci                                   # everything (lint, unit, vectors, conformance, timing, fuzz)
    node --test 'packages/ts/**/*.test.ts'    # just this SDK
