// Package legacy is a stub. It is implemented by the loop that owns packages/*/legacy (see loops/).
package legacy

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// VerifyJwt is not implemented yet; it returns pqs.ErrNotImplemented.
func VerifyJwt(args ...any) error {
	return fmt.Errorf("legacy.VerifyJwt: %w", pqs.ErrNotImplemented)
}
