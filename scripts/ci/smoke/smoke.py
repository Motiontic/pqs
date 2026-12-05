"""Release smoke test for the PyPI package: run with the interpreter of a fresh venv that installed
the built pqlock wheel, from a directory outside the repo, so it imports the installed package."""

from pqlock import keyset, seal, sign, tokens
from pqlock.errors import OpenError

sk = keyset.create("seal")
pub = keyset.load(keyset.dump(keyset.public(sk)))
env = seal.to_text(seal.seal(b"smoke", pub))
assert seal.open(env, keyset.load(keyset.dump(sk, secret=True))) == b"smoke"
try:
    seal.open(env[:-4] + "AAAA", sk)
    raise SystemExit("tampered envelope opened")
except OpenError:
    pass

gk = keyset.create("sign")
sig = sign.sign(b"release", gk)
sign.verify(b"release", sig, keyset.public(gk))

tk = keyset.create("token")
t = tokens.issue({"iss": "https://login.example", "sub": "u1", "aud": "api"}, tk)
assert tokens.check(t, keyset.public(tk), iss="https://login.example", aud="api")["sub"] == "u1"
print("pypi smoke: ok (seal/open, sign/verify, tokens)")
