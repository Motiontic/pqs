# Quickstart: Python (>= 3.12)

PQS for Python is a pure-Python package on pyca `cryptography` >= 47 (OpenSSL >= 3.5).

    pip install pqs==0.1.0        # in this repo: PYTHONPATH=packages/py

The full program is [`docs/examples/quickstart.py`](../examples/quickstart.py). Note the argument
order: the data comes first, the keyset last (`seal.seal(plaintext, keyset)`).

## 1. Keys

```python
from pqs import keyset, seal, sign, tokens
from pqs.errors import OpenError, VerifyError

seal_keys = keyset.create("seal")                  # PQS-DEFAULT
private_json = keyset.dump(seal_keys)              # a secret: secret store only
public_json = keyset.dump(keyset.public(seal_keys))  # safe to hand to senders
```

`repr()` of a key never shows its secret.

## 2. Seal and open

```python
envelope = seal.seal(b"card 4242 4242 4242 4242", keyset.load(public_json))
text = seal.to_text(envelope)                      # "pqs1.…"
plaintext = seal.open(text, keyset.load(private_json))
```

`open` raises `OpenError`, and only that, for every failure, with no partial plaintext.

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
keyset.create("seal", suite="PQS-HIGH")
keyset.create("sign", suite="PQS-CNSA")
```

`keyset.add(ks)` without `suite=` adds a PQS-DEFAULT key, even to a PQS-HIGH keyset. Name the suite
when you rotate: `keyset.add(ks, suite="PQS-HIGH")` (see [migration.md](../migration.md)).

## 6. Run the tests

    PYTHONPATH=packages/py python3 -m unittest discover -s packages/py -t packages/py -p 'test_*.py'
