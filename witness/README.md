# Witness setup for PQS

`pqs.config.json` is a Witness `RepoConfig` (schema: `@witness/contracts` `repo-config.ts`). Apply it with:

    witness config set --file witness/pqs.config.json

It was checked offline against `RepoConfig` + `StackConfig` before the Witness project existed.
How it differs from the first draft, and why:

- **Port 8080 is reserved** (witnessd's front door). The harness listens on **8000** and is the `primary`,
  `public` service, so the bare preview host serves it. Other reserved ports: 4317-4319, 6379, 49983.
- **No top-level `build` or `toolchains`.** Build and runtime are per service. The harness carries
  `build: "make ci"` and all three runtimes (node 26, python 3.13, go 1.27); every use-case service
  `dependsOn: ["harness"]` and runs from that build, so `make ci` must also produce the Go use-case
  binaries under `usecases/*/bin/`.
- **No `backing` containers.** Witness has no Postgres/MinIO service type. Redis is built in
  (`{{redis}}`). Postgres comes from the project's database setting (a Neon branch per feature when a
  PR touches `migrationPaths`, giving `DATABASE_URL`) or a repo `DATABASE_URL` secret. MinIO has no
  equivalent yet: uc3 needs an S3-compatible bucket from a secret, or a local-disk fallback.
- **No `secrets` list.** Secrets are set with `witness secrets`, encrypted on the device. PQS needs
  none: test keys are generated inside the sandbox, so `PQS_TEST_MASTER_KEY` was dropped.
- **Wiring** gives every process `PORT` and an internal URL for each service (`PQS_<SVC>_URL`), so the
  harness can reach the use cases without hard-coded ports.
- The draft listed 13 processes; the L00 spec says 17. Add the missing ones here when L00 decides them.
