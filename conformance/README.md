# Conformance

`make conformance` runs `conformance/run.sh`: each SDK's vector runner against `spec/vectors/`.

| SDK | Runner the SDK loop adds | Owner |
|---|---|---|
| ts | `packages/ts/test/vectors.test.ts` | L01 |
| py | `packages/py/tests/test_vectors.py` (module `tests.test_vectors`, run with `PYTHONPATH=packages/py`) | L02 |
| go | `packages/go/vectors_test.go` (tests named `TestVectors*`) | L03 |

Until a runner exists the SDK reports `PENDING`; a missing toolchain reports `SKIP`. Neither fails the
build unless `PQS_CONFORMANCE_STRICT=1`. L04 owns this folder: it adds the 9+9 cross-language matrix
and turns strict mode on in `make ci`.
