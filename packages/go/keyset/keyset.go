// Package keyset is a stub. It is implemented by the loop that owns packages/*/keyset (see loops/).
package keyset

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// Create is not implemented yet; it returns pqs.ErrNotImplemented.
func Create(args ...any) error {
	return fmt.Errorf("keyset.Create: %w", pqs.ErrNotImplemented)
}

// Load is not implemented yet; it returns pqs.ErrNotImplemented.
func Load(args ...any) error {
	return fmt.Errorf("keyset.Load: %w", pqs.ErrNotImplemented)
}

// Add is not implemented yet; it returns pqs.ErrNotImplemented.
func Add(args ...any) error {
	return fmt.Errorf("keyset.Add: %w", pqs.ErrNotImplemented)
}

// Promote is not implemented yet; it returns pqs.ErrNotImplemented.
func Promote(args ...any) error {
	return fmt.Errorf("keyset.Promote: %w", pqs.ErrNotImplemented)
}

// Retire is not implemented yet; it returns pqs.ErrNotImplemented.
func Retire(args ...any) error {
	return fmt.Errorf("keyset.Retire: %w", pqs.ErrNotImplemented)
}
