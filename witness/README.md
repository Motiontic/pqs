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
- **No `backing` containers.** Witness has no Postgres/MinIO service type. Redis is built in
  (`{{redis}}`). Postgres comes from the project's database setting (a Neon branch per feature when a
  PR touches `migrationPaths`, giving `DATABASE_URL`) or a repo `DATABASE_URL` secret. MinIO has no
  equivalent yet: uc3 needs an S3-compatible bucket from a secret, or a local-disk fallback.
- **No `secrets` list.** Secrets are set with `witness secrets`, encrypted on the device. PQL needs
  none: test keys are generated inside the sandbox, so `PQL_TEST_MASTER_KEY` was dropped.
- **Wiring** gives every process `PORT` and an internal URL for each service (`PQL_<SVC>_URL`), so the
  harness can reach the use cases without hard-coded ports.
- **Process count (decided in L00).** 13 app processes: the harness plus 12 use-case services
  (uc1-login, uc1-api, uc2-customers, uc3-backup, uc4-installer, uc5-sender, uc5-receiver,
  uc6-tls-server, uc6-tls-client, uc7-agent, uc7-tools, uc8-legacy). The "17 + Postgres + MinIO" line in
  the first L00 draft is superseded: every process L00 creates is listed, and the stored config
  (version 1) is identical to this file, so L00 did not re-apply it. A loop that adds a process edits
  this file and runs `witness config set --file witness/pql.config.json --base-version <current>`.
- **Postgres (uc2).** From the project's database setting: a Neon branch per feature when a PR touches
  `usecases/uc2-db-fields/migrations/**` (`migrationPaths`), exposed as `DATABASE_URL`; otherwise a repo
  `DATABASE_URL` secret. L06 wires it; the L00 placeholder needs no database.
- **MinIO (uc3).** No Witness equivalent. L06 either reads an S3-compatible bucket from secrets or uses a
  local-disk store under the service's working directory. The L00 placeholder needs neither.
- **Build.** Only the harness has `build: "make ci"`. `make build` (part of `make ci`) compiles every
  `usecases/<uc>/cmd/<name>` Go command to `usecases/<uc>/bin/<name>`, which is what the Go services start.
