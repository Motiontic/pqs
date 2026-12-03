// Package seal is a stub. It is implemented by the loop that owns packages/*/seal (see loops/).
package seal

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Seal is not implemented yet; it returns pqs.ErrNotImplemented.
func Seal(args ...any) error {
	return fmt.Errorf("seal.Seal: %w", pqs.ErrNotImplemented)
}

// Open is not implemented yet; it returns pqs.ErrNotImplemented.
func Open(args ...any) error {
	return fmt.Errorf("seal.Open: %w", pqs.ErrNotImplemented)
}
