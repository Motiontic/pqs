# uc4: Release signing: detached .pqssig checked by a Node installer

Owner: L07-sign-release-webhooks. Status: active.

Services: `uc4-installer` (node, port 8401)

How it works:
- The release pipeline is the pqs CLI (`cli/`, built here as `bin/pqs` by `cmd/pqs`). At start the
  installer service runs, inside the sandbox:
  `pqs keys new --purpose sign --out release.key --public-out release.pub.json`, builds
  `app-1.0.0.tar.gz`, and `pqs sign --release -k release.key app-1.0.0.tar.gz`, which writes the
  detached `app-1.0.0.tar.gz.pqssig`. A second keyset (an attacker's own valid key) signs the same
  file. Private keysets stay in a 0700 temp folder and are never served.
- A `.pqssig` is the text form of a PQSG signature (spec/envelope.md section 5, composite ML-DSA-65 +
  Ed25519) over the file's exact bytes: `pqsg.<base64url>` and a newline. Any PQS SDK verifies it
  with `sign.verify`; the CLI with `pqs verify --release -k PUBLIC FILE`.
- The installer pins only the public keyset and verifies every `POST /install` with the Node SDK
  (`packages/ts` `sign.verify`) before writing the artifact.

Routes: `GET /health`, `GET /release` (artifact, signature, wrong-key signature),
`POST /install {name, artifact (base64), signature}` → 200 installed / 400 rejected.

Checks:
- valid install ok
- flipped byte fails (artifact and signature)
- wrong key fails
- stripped classic half fails (Ed25519 half removed, and zeroed in place)
- valid install still ok after attacks

Limits: the signature covers the file bytes only, not its name or version, so it does not by itself
stop a rollback to an older, validly signed release; pin versions or sign a manifest for that.
