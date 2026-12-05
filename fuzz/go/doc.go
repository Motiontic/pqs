// Package fuzz holds the native Go fuzz targets of the Go SDK (fuzz_test.go) and the deterministic
// "just over the limit" checks (limits_test.go). It has no non-test code: this file exists so the
// package also builds outside `go test`, which ClusterFuzzLite's compile_native_go_fuzzer needs
// (it compiles fuzz_test.go as a normal file against a libFuzzer shim of package testing).
package fuzz
