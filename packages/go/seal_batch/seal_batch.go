// Package sealbatch is a stub. It is implemented by the loop that owns packages/*/seal_batch (see loops/).
package sealbatch

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// SealBatch is not implemented yet; it returns pqs.ErrNotImplemented.
func SealBatch(args ...any) error {
	return fmt.Errorf("seal_batch.SealBatch: %w", pqs.ErrNotImplemented)
}

// OpenBatch is not implemented yet; it returns pqs.ErrNotImplemented.
func OpenBatch(args ...any) error {
	return fmt.Errorf("seal_batch.OpenBatch: %w", pqs.ErrNotImplemented)
}
