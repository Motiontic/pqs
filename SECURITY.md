# Security policy

> **Unaudited preview.** PQL 0.2.x has not been independently audited. Do not use it to protect
> production data until an external audit is published. The wire format can still change before 1.0.

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue, pull request or discussion.

1. **GitHub private vulnerability reporting (preferred):** on this repository, go to
   **Security → Report a vulnerability**. Only the maintainers can see the report.
2. **Email:** [security@motiontic.com](mailto:security@motiontic.com).

Include the affected package (npm `pqlock`, PyPI `pqlock`, the Go module or the `pql` CLI), the
version or commit, a description, and a proof of concept or reproduction steps. Tell us whether
you want to be credited.

## What happens next

- We acknowledge the report within 3 business days and send an initial assessment within 10 business days.
- We agree a fix and a disclosure date with you, and keep you updated until the fix ships.
- **Disclosure window: 90 days** from the day we acknowledge the report. If a fix needs more
  time, we ask you for an extension and explain why. If the issue is being actively exploited, we
  may disclose earlier, together with mitigations.
- Fixes ship as a patch release of every affected SDK, with a GitHub security advisory (and a CVE
  where one applies).

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x (preview) | Yes. Security fixes go to the latest 0.2.x release only. |
| < 0.2 | No. Upgrade to 0.2.x (see CHANGELOG.md for the breaking changes). |

## Scope

In scope:
- The SDKs in `packages/ts`, `packages/py` and `packages/go`: seal/open, sign/verify, keysets,
  tokens, policy, TLS helpers, audit log, stream, rotate, webhooks, seal_batch and legacy.
- The wire format and test vectors in `spec/`, including any disagreement between the SDKs and the spec.
- The `pql` CLI (`scan`, `cbom`, `audit verify`, release signing).
- Side channels in PQL's own code, such as non-constant-time comparisons or parsing (see `timing/`).

Out of scope:
- Bugs in the underlying engines (OpenSSL through Node `node:crypto` and pyca/cryptography, and
  the Go standard library). Report those upstream. Do tell us if PQL uses them unsafely.
- The demo services in `usecases/` and the CI and Witness configuration. They are test fixtures,
  not shipped code.
- Attacks that need an already compromised host, key material or build environment.
- Denial of service through very large inputs that the caller chose to process. Every input PQL
  parses has a fixed maximum size ([spec/limits.md](spec/limits.md)); an input under its limit
  that still exhausts memory or CPU is in scope.

See `docs/threat-model.md` for what PQL defends against and what it does not.
