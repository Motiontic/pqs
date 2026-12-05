# Quickstart: Python (>= 3.12)

PQL for Python is a pure-Python package on pyca `cryptography` >= 47 (OpenSSL >= 3.5).

    pip install pqlock           # in this repo: PYTHONPATH=packages/py

The full program is [`docs/examples/quickstart.py`](../examples/quickstart.py). Note the argument
order: the data comes first, the keyset last (`seal.seal(plaintext, keyset)`).

## 1. Keys

```python
from pqlock import keyset, seal, sign, tokens
from pqlock.errors import OpenError, VerifyError

seal_keys = keyset.create("seal")                  # PQL-DEFAULT
private_json = keyset.dump(seal_keys, secret=True)  # a secret: secret store only
public_json = keyset.dump(keyset.public(seal_keys))  # safe to hand to senders
```

`repr()` of a key never shows its secret.

## 2. Seal and open

```python
envelope = seal.seal(b"card 4242 4242 4242 4242", keyset.load(public_json))
text = seal.to_text(envelope)                      # "pql1.…"
plaintext = seal.open(text, keyset.load(private_json))
```

`open` raises `OpenError`, and only that, for every failure, with no partial plaintext.

**Database fields: use `seal_batch`, not bare `seal`.** A `seal` envelope is not bound to where it
is stored, so someone who can write to the database can move one row's envelope into another row
and it still opens. `seal_batch` binds each field to a context (table, column, row id), refuses an
empty one, and a moved field fails to open.

## 3. Sign and verify

```python
sign_keys = keyset.create("sign")
sig = sign.sign(b"release v0.1.0", sign_keys)
sign.verify(b"release v0.1.0", sig, keyset.public(sign_keys))   # None, or raises VerifyError
```

## 4. Login tokens

```python
token_keys = keyset.create("token")
token = tokens.issue({"iss": "https://login.example", "sub": "user-1", "aud": "api"}, token_keys)
claims = tokens.check(token, keyset.public(token_keys), iss="https://login.example", aud="api")
```

## 5. Choosing a suite

```python
keyset.create("seal", suite="PQL-HIGH")
keyset.create("sign", suite="PQL-CNSA")
```

`keyset.add(ks)` without `suite=` adds a key of the primary key's suite, so a PQL-HIGH keyset stays
PQL-HIGH (see [migration.md](../migration.md)).

## 6. Run the tests

    PYTHONPATH=packages/py python3 -m unittest discover -s packages/py -t packages/py -p 'test_*.py'
