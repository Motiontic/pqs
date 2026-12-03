// Package audit is a stub. It is implemented by the loop that owns packages/*/audit (see loops/).
package audit

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Append is not implemented yet; it returns pqs.ErrNotImplemented.
func Append(args ...any) error {
	return fmt.Errorf("audit.Append: %w", pqs.ErrNotImplemented)
}

// Verify is not implemented yet; it returns pqs.ErrNotImplemented.
func Verify(args ...any) error {
	return fmt.Errorf("audit.Verify: %w", pqs.ErrNotImplemented)
}
