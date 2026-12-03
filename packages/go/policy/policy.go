// Package policy is a stub. It is implemented by the loop that owns packages/*/policy (see loops/).
package policy

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Load is not implemented yet; it returns pqs.ErrNotImplemented.
func Load(args ...any) error {
	return fmt.Errorf("policy.Load: %w", pqs.ErrNotImplemented)
}
