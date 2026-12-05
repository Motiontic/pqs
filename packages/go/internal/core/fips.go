package core

import "github.com/Motiontic/pqs/packages/go/fips"

// SealSuiteAllowed reports whether suite s may seal or open in the current mode. It is the one
// place the FIPS rule for sealing lives: in FIPS mode only PQL-CNSA (ML-KEM-1024, AES-256-GCM,
// HKDF-SHA384) is allowed, because PQL-DEFAULT uses X25519 and PQL-HIGH a KEM combiner that is
// not a FIPS-approved construction. Every path that picks a KEM by suite (key generation for
// purpose seal, SealPrimary, SealWith, Open) asks it first.
func SealSuiteAllowed(s Suite) bool {
	return !fips.Enabled() || s == SuiteCNSA
}

// errFIPSSeal is the keyset error for a refused seal suite.
func errFIPSSeal(s Suite) error {
	return errf("FIPS mode allows only PQL-CNSA seal keys, not %s", s)
}
