#!/bin/bash -eu
# ClusterFuzzLite build: compile every native Go fuzz target in fuzz/go (func FuzzX(f *testing.F)
# in fuzz/go/fuzz_test.go) into a libFuzzer binary in $OUT. Runs inside the image from Dockerfile,
# with the repo at $SRC/pqs.
#
# - compile_native_go_fuzzer compiles fuzz_test.go as a normal file against go-118-fuzz-build's
#   shim of package testing, so the fuzz/go module needs that shim as a requirement. The version is
#   pinned (the commit the image's go-118-fuzz-build is built from), and go.sum is checked by the
#   Go checksum database.
# - The fuzzers read spec/vectors (and fuzz/corpus) at start. They look next to their own binary,
#   in $OUT/pql-fuzz-root, when the repo is not at ../.. (fuzz/go/fuzz_test.go: root()).
# - compile_native_go_fuzzer only prints a message when it cannot find a function (for example
#   when one target name is a prefix of another), so every binary is checked afterwards.
cd "$SRC/pqs/fuzz/go"
go get github.com/AdamKorcz/go-118-fuzz-build/testing@v0.0.0-20250520111509-a70c2aa677fa

mkdir -p "$OUT/pql-fuzz-root/spec" "$OUT/pql-fuzz-root/fuzz"
cp -R "$SRC/pqs/spec/vectors" "$OUT/pql-fuzz-root/spec/"
cp -R "$SRC/pqs/fuzz/corpus" "$OUT/pql-fuzz-root/fuzz/"

targets=$(sed -nE 's/^func (Fuzz[A-Za-z0-9_]+)\(f \*testing\.F\).*/\1/p' fuzz_test.go)
[ -n "$targets" ] || { echo "build.sh: no fuzz targets in fuzz/go/fuzz_test.go"; exit 1; }
for t in $targets; do
  compile_native_go_fuzzer github.com/Motiontic/pqs/fuzz/go "$t" "$t"
  [ -x "$OUT/$t" ] || { echo "build.sh: $t was not built"; exit 1; }
done
