# Release signing key

`pql-release.public.json` is the public PQL keyset that signs every official PQL release artifact
(the `pql` CLI archives and `SHA256SUMS` on GitHub Releases). Suite PQL-DEFAULT: ML-DSA-65 +
Ed25519 composite signature. Primary kid: `f2a3010c66e7c830`.

Verify a download:

    pql verify --release -k release/pql-release.public.json pql_0.1.0_linux_amd64.tar.gz
    # prints "ok", or fails with exit 1

    shasum -a 256 -c SHA256SUMS --ignore-missing
    pql verify --release -k release/pql-release.public.json SHA256SUMS

Bootstrapping: your first `pql` binary cannot verify itself. Check its archive against `SHA256SUMS`,
and verify `SHA256SUMS.pqlsig` with a `pql` you built from source (`cd cli && go build -o pql .`).

The private half is held by the maintainers and never enters this repository. If it is ever
replaced, the new public keyset lands here in a signed commit, and the change is noted in
CHANGELOG.md.
