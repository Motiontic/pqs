// Package pqs holds the shared PQS errors. Owned by L03 (packages/go/).
// Each feature lives in its own subpackage (seal, sign, keyset, ...), so loops never share a file.
package pqs

import "errors"

// ErrNotImplemented is returned (wrapped) by every stub until its loop implements it.
var ErrNotImplemented = errors.New("pqs: not implemented yet")

// ErrOpen is the single error Open returns, whatever failed (spec/envelope.md section 3).
var ErrOpen = errors.New("pqs: open failed")

// ErrVerify is the single error Verify/Check return (spec/envelope.md section 5, spec/tokens.md).
var ErrVerify = errors.New("pqs: verification failed")
