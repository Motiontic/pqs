# uc7: Signed agent tool calls and audit log: Python agent to Node tools

Owner: L09-agent-audit. Status: active.

Services: `uc7-agent` (python, port 8701), `uc7-tools` (node, port 8702). Formats:
[packages/go/audit/FORMAT.md](../../packages/go/audit/FORMAT.md).

- **uc7-agent** (`agent.py`) holds an ML-DSA-65 + Ed25519 `sign` keyset generated at start. `POST /act
  {"tool", "args"}` signs a `pqs-call/v0` envelope (agent id, tool, SHA-256 of the args, nonce,
  timestamp, PQSG signature) with `pqs.audit.sign_call` and sends it to uc7-tools over JSON-RPC.
- **uc7-tools** (`tools.js`) serves JSON-RPC 2.0 `tools/call` at `POST /rpc`. It pins the agent's public
  keyset (fetched once from `PQS_UC7_AGENT_URL/keys/public`), verifies each call with
  `audit.verifyCall` (args hash, signature, 120 s freshness, nonce replay cache) and runs only the ones
  that pass. Every decision, accepted or refused with its reason, is appended to a hash-chained,
  signed `pqs-audit/v0` log (`GET /audit/log`, public key at `GET /keys/audit-public`).
- **`bin/pqs`** is the pqs CLI (built from `cmd/pqs` by `make build`): `pqs audit verify` finds the first
  bad entry of a log.

Checks (`scenario.mjs`):
- signed call accepted
- unsigned call refused (no envelope; signature stripped)
- forged call refused (attacker key claiming the agent's id; unknown agent id)
- tampered call refused (args edited; args and args hash edited)
- replayed call refused
- audit log verifies and records every decision (`pqs audit verify` with a length/head anchor)
- edited log entry detected: the replay refusal is rewritten as "accepted"; `pqs audit verify` and the
  tool server's verifier both name that entry as the first bad one

Run locally (after `make ci`, from the repo root):

    PORT=8702 PQS_UC7_AGENT_URL=http://127.0.0.1:8701 scripts/run.sh node usecases/uc7-agent-tools/tools.js &
    PORT=8701 PQS_UC7_TOOLS_URL=http://127.0.0.1:8702 scripts/run.sh python3 usecases/uc7-agent-tools/agent.py &
    PQS_UC7_AGENT_URL=http://127.0.0.1:8701 PQS_UC7_TOOLS_URL=http://127.0.0.1:8702 \
      PORT=8000 scripts/run.sh node usecases/harness/server.js &
    curl -s localhost:8000/run/uc7
