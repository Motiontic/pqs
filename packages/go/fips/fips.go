// Package fips is PQL's FIPS mode switch.
//
// In FIPS mode PQL restricts itself to FIPS-approved algorithms that run inside the Go
// Cryptographic Module (crypto/fips140):
//
//   - Sealing (keyset create/add for purpose seal, seal, open, seal_batch, stream, rotate and the
//     CLI) accepts only PQL-CNSA keys (ML-KEM-1024, AES-256-GCM, HKDF-SHA384). PQL-DEFAULT uses
//     X25519 and PQL-HIGH a KEM combiner that is not a FIPS-approved construction.
//   - Signatures (every suite), tokens, webhooks, audit and legacy verify are allowed: every
//     algorithm in them is FIPS-approved.
//   - The tls helpers offer SecP256r1MLKEM768 instead of X25519MLKEM768.
//
// FIPS mode is on whenever the Go Cryptographic Module runs in FIPS 140-3 mode
// (GODEBUG=fips140=on or only, or a binary built with GOFIPS140): it turns on by itself, and
// Enable fails without it. It cannot be turned off.
//
// PQL is not a validated cryptographic module. FIPS 140-3 validation belongs to the Go
// Cryptographic Module; PQL only refuses to use anything else.
package fips

import (
	"crypto/fips140"
	"errors"
	"sync/atomic"
)

// ErrUnavailable is returned by Enable when the Go Cryptographic Module is not in FIPS 140-3 mode.
var ErrUnavailable = errors.New("pql: FIPS mode needs the Go Cryptographic Module in FIPS 140-3 mode (run with GODEBUG=fips140=on)")

var on atomic.Bool

// Enable turns FIPS mode on for the whole process. It fails, and changes nothing, unless
// crypto/fips140.Enabled() is true. Once on, FIPS mode stays on.
func Enable() error {
	if !fips140.Enabled() {
		return ErrUnavailable
	}
	on.Store(true)
	return nil
}

// Enabled reports whether FIPS mode is on. It is true from the start when the Go Cryptographic
// Module is in FIPS 140-3 mode.
func Enabled() bool {
	return on.Load() || fips140.Enabled()
}
