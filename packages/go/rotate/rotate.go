// Package rotate is a stub. It is implemented by the loop that owns packages/*/rotate (see loops/).
package rotate

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Rewrap is not implemented yet; it returns pqs.ErrNotImplemented.
func Rewrap(args ...any) error {
	return fmt.Errorf("rotate.Rewrap: %w", pqs.ErrNotImplemented)
}
