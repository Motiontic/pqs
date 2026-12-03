// Package webhooks is a stub. It is implemented by the loop that owns packages/*/webhooks (see loops/).
package webhooks

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Sign is not implemented yet; it returns pqs.ErrNotImplemented.
func Sign(args ...any) error {
	return fmt.Errorf("webhooks.Sign: %w", pqs.ErrNotImplemented)
}

// Verify is not implemented yet; it returns pqs.ErrNotImplemented.
func Verify(args ...any) error {
	return fmt.Errorf("webhooks.Verify: %w", pqs.ErrNotImplemented)
}
