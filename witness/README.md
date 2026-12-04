# Witness setup for PQL

`pql.config.json` is a Witness `RepoConfig` (schema: `@witness/contracts` `repo-config.ts`). Apply it with:

    witness config set --file witness/pql.config.json

It was checked offline against `RepoConfig` + `StackConfig` before the Witness project existed.
How it differs from the first draft, and why:

- **Port 8080 is reserved** (witnessd's front door). The harness listens on **8000** and is the `primary`,
  `public` service, so the bare preview host serves it. Other reserved ports: 4317-4319, 6379, 49983.
- **No top-level `build` or `toolchains`, and no `runtime` pins.** Build and runtime are per service,
  and the sandbox has one version of each runtime (Node 22, Go 1.23, Python 3.12), older than PQL
  needs (Node >= 26 and Go >= 1.27 for ML-KEM / ML-DSA). So every service has `runtime: {}` and
  `make ci` starts with `scripts/toolchain.sh`, which fetches Node 26.14.0 (checked against
  nodejs.org's SHASUMS256) and Go 1.27.4 (through `GOTOOLCHAIN`, checked against sum.golang.org)
  into `.toolchain/` only when the machine's own are too old. Node and Python services start
  through `scripts/run.sh`, which puts `.toolchain/bin` first on PATH. Every use-case service
  `dependsOn: ["harness"]` and runs from the harness build, so `make ci` also produces the Go
  use-case binaries under `usecases/*/bin/`.
- **Dependencies are installed by `make ci` too** (the sandbox runs nothing else): every tracked
  `packages/py/requirements*.txt` and `usecases/*/requirements*.txt` goes into `.toolchain/venv`
  (`.toolchain/bin/python3` runs it), and `npm ci` runs wherever a `package-lock.json` is tracked.
- **No `backing` containers.** Witness has no Postgres/MinIO service type, but a service is any
  command, so the real servers run as services of their own: `uc2-postgres` and `uc3-minio` (below).
  There is no `migrationPaths`: uc2 runs its own migrations against `uc2-postgres`, and no
  provider database branch is created, so nothing else can supply a `DATABASE_URL`.
- **No `secrets` list.** Secrets are set with `witness secrets`, encrypted on the device. PQL needs
  three, all random and used only inside the deployment: `PGPASSWORD` (the `uc2-postgres` superuser,
  also read by uc2's driver) and `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (the `uc3-minio` root
  user, also read by uc3's boto3 client). Test keys are generated inside the sandbox.
- **Wiring** gives every process `PORT` and an internal URL for each service (`PQL_<SVC>_URL`), so the
  harness can reach the use cases without hard-coded ports.
- **Process count.** 15 app processes: the harness, 12 use-case services (uc1-login, uc1-api,
  uc2-customers, uc3-backup, uc4-installer, uc5-sender, uc5-receiver, uc6-tls-server,
  uc6-tls-client, uc7-agent, uc7-tools, uc8-legacy) and the two real servers (uc2-postgres,
  uc3-minio, added in release-blockers). A loop that adds a process edits this file and runs `witness config set --file witness/pql.config.json --base-version <current>`.
- **Postgres (uc2).** `uc2-postgres` (`usecases/infra/postgres.mjs`) runs a real PostgreSQL server
  from pinned binaries (`scripts/infra.py`, run by `make ci`) on 127.0.0.1:5433, scram-sha-256,
  password `PGPASSWORD`. It answers `/health` itself. uc2 gets `DATABASE_URL` from wiring. There is
  no embedded fallback: without the server uc2 stays unhealthy.
- **MinIO (uc3).** `uc3-minio` (`usecases/infra/minio.mjs`) runs a real MinIO server, built from
  source at a pinned release (MinIO publishes no binaries), health `/minio/health/ready`. uc3 gets
  `S3_ENDPOINT` from wiring. There is no in-process fallback.
- **Build.** Only the harness has `build: "make ci"`. `make build` (part of `make ci`) compiles every
  `usecases/<uc>/cmd/<name>` Go command to `usecases/<uc>/bin/<name>`, which is what the Go services start.
