package fips

import (
	"crypto/fips140"
	"errors"
	"testing"
)

// The suite runs twice (make unit): once normally and once with GODEBUG=fips140=on.
func TestEnable(t *testing.T) {
	if Enabled() != fips140.Enabled() {
		t.Fatalf("Enabled() = %v at start, crypto/fips140.Enabled() = %v", Enabled(), fips140.Enabled())
	}
	err := Enable()
	if !fips140.Enabled() {
		if !errors.Is(err, ErrUnavailable) || Enabled() {
			t.Fatalf("Enable without crypto/fips140: err %v, Enabled %v", err, Enabled())
		}
		return
	}
	if err != nil || !Enabled() {
		t.Fatalf("Enable with crypto/fips140: err %v, Enabled %v", err, Enabled())
	}
	if err := Enable(); err != nil || !Enabled() { // idempotent, one-way
		t.Fatalf("second Enable: %v", err)
	}
}
