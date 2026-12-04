# uc5: Signed webhooks: Go sender to Python receiver

Owner: L07-sign-release-webhooks. Status: active.

Services: `uc5-sender` (go, port 8501, `cmd/sender`), `uc5-receiver` (python, port 8502, `receiver.py`)

How it works:
- The sender generates two ML-DSA-44 keys inside the sandbox: the trusted one and a rogue one the
  receiver has never seen. `POST /send` builds an event, signs it with `packages/go/webhooks` and
  posts it to the receiver with one header:

      PQL-Webhook-Signature: t=<unix seconds>,kid=<16 hex>,sig=<base64url ML-DSA-44 signature>

- The receiver (`packages/py` `pqlock.webhooks`) accepts a delivery only if the kid is trusted, the
  timestamp is within 5 minutes of its clock (both directions), the signature verifies over
  `kid "." t "." body` (FIPS 204 context `PQL webhook v1`), and the same signed delivery was not
  accepted before (in-process replay cache, entries kept until they leave the window; a full cache
  rejects rather than forgets). Rejections are 401 with a reason: `malformed`, `unknown_key`,
  `expired`, `bad_signature`, `replay`, `cache_full`.
- Trust bootstrap: `PQL_UC5_TRUSTED_KEYS` (comma-separated base64url public keys) when set; else the
  receiver fetches the sender's `GET /keys` once over the sandbox's internal network and checks each
  advertised kid against its key. That fetch is a demo convenience; production receivers configure
  public keys out of band.

Wire format v1 (same in packages/{go,py,ts}/webhooks): secret = 32-byte ML-DSA-44 seed; public =
1312 bytes; kid = hex(SHA-256("PQL1 webhook kid" || public)[0:8]); signature 2420 bytes.

Checks:
- valid webhook accepted
- replay rejected
- edited body rejected
- unknown key rejected
- outside 5-minute window rejected (-6 min and +6 min rejected, -4 min accepted)
- missing or malformed signature rejected
- node sdk verifies the go signature
