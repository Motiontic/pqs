# docs/quickstart/python.md, runnable: PYTHONPATH=packages/py python3 docs/examples/quickstart.py
from pqlock import keyset, seal, sign, tokens
from pqlock.errors import OpenError

# 1. Keys. One keyset per purpose. A private keyset is a secret: store it like a password.
seal_keys = keyset.create("seal")  # PQL-DEFAULT: X-Wing (ML-KEM-768 + X25519) + AES-256-GCM
private_json = keyset.dump(seal_keys, secret=True)  # goes to your secret store
public_json = keyset.dump(keyset.public(seal_keys))  # safe to ship to senders

# 2. Seal with the public keyset, open with the private one.
sender = keyset.load(public_json)
envelope = seal.seal(b"card 4242 4242 4242 4242", sender)
text = seal.to_text(envelope)  # "pql1.…"
receiver = keyset.load(private_json)
print("opened:", seal.open(text, receiver).decode())

# Tampering fails closed with one error type and no partial plaintext.
bad = bytearray(envelope)
bad[-1] ^= 1
try:
    seal.open(bytes(bad), receiver)
except OpenError:
    print("tampered: True")

# 3. Detached signatures (composite ML-DSA-65 + Ed25519).
sign_keys = keyset.create("sign")
sig = sign.sign(b"release v0.1.0", sign_keys)
sign.verify(b"release v0.1.0", sig, keyset.public(sign_keys))  # raises VerifyError on failure
print("verified: True")

# 4. Login tokens (ML-DSA-65 JWS).
token_keys = keyset.create("token")
token = tokens.issue({"iss": "https://login.example", "sub": "user-1", "aud": "api"}, token_keys)
print("claims.sub:", tokens.check(token, keyset.public(token_keys), iss="https://login.example", aud="api")["sub"])

# 5. Higher security level: PQL-HIGH or PQL-CNSA.
high = keyset.create("seal", suite="PQL-HIGH")
print("PQL-HIGH envelope bytes:", len(seal.seal(b"x", high)))
