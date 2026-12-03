// Package tokens is a stub. It is implemented by the loop that owns packages/*/tokens (see loops/).
package tokens

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Issue is not implemented yet; it returns pqs.ErrNotImplemented.
func Issue(args ...any) error {
	return fmt.Errorf("tokens.Issue: %w", pqs.ErrNotImplemented)
}

// Check is not implemented yet; it returns pqs.ErrNotImplemented.
func Check(args ...any) error {
	return fmt.Errorf("tokens.Check: %w", pqs.ErrNotImplemented)
}
