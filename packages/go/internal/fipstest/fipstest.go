// Package fipstest lets tests skip exactly what FIPS mode refuses. The suite runs twice (make
// unit): normally and with GODEBUG=fips140=on; FIPS-mode tests assert the refusals themselves.
package fipstest

import (
	"testing"

	"github.com/Motiontic/pqs/packages/go/fips"
	"github.com/Motiontic/pqs/packages/go/internal/core"
)

// SkipSeal skips t when FIPS mode refuses sealing with suite s (PQL-DEFAULT and PQL-HIGH).
func SkipSeal(t testing.TB, s core.Suite) {
	t.Helper()
	if !core.SealSuiteAllowed(s) {
		t.Skipf("FIPS mode refuses %s sealing (only PQL-CNSA); covered by the FIPS-mode tests", s)
	}
}

// SkipDefaultSeal skips t in FIPS mode: the test seals with PQL-DEFAULT keys.
func SkipDefaultSeal(t testing.TB) { t.Helper(); SkipSeal(t, core.SuiteDefault) }

// SkipUnlessFIPS skips t unless FIPS mode is on.
func SkipUnlessFIPS(t testing.TB) {
	t.Helper()
	if !fips.Enabled() {
		t.Skip("FIPS mode is off (run with GODEBUG=fips140=on)")
	}
}
