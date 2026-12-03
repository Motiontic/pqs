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

// ErrKeyset is returned (wrapped, with a reason) when a keyset file or keyset operation is invalid:
// a bad file, a wrong purpose for the operation, a missing secret, an unknown kid (spec/keyset.md).
// Open and Verify never return it; they return ErrOpen / ErrVerify whatever failed.
var ErrKeyset = errors.New("pqs: invalid keyset")

// ErrPolicy is returned (wrapped, with a reason) when a policy file is invalid.
var ErrPolicy = errors.New("pqs: invalid policy")
