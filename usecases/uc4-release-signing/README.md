# uc4: Release signing: detached .pqlsig checked by a Node installer

Owner: L07-sign-release-webhooks. Status: active.

Services: `uc4-installer` (node, port 8401)

How it works:
- The release pipeline is the pql CLI (`cli/`, built here as `bin/pql` by `cmd/pql`). At start the
  installer service runs, inside the sandbox:
  `pql keys new --purpose sign --out release.key --public-out release.pub.json`, builds
  `app-1.0.0.tar.gz`, and `pql sign --release -k release.key app-1.0.0.tar.gz`, which writes the
  detached `app-1.0.0.tar.gz.pqlsig`. A second keyset (an attacker's own valid key) signs the same
  file. Private keysets stay in a 0700 temp folder and are never served.
- A `.pqlsig` is the text form of a PQLG signature (spec/envelope.md section 5, composite ML-DSA-65 +
  Ed25519) over the file's exact bytes: `pqlg.<base64url>` and a newline. Any PQL SDK verifies it
  with `sign.verify`; the CLI with `pql verify --release -k PUBLIC FILE`.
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
