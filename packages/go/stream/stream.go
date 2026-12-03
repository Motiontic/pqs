// Package stream is a stub. It is implemented by the loop that owns packages/*/stream (see loops/).
package stream

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// SealStream is not implemented yet; it returns pqs.ErrNotImplemented.
func SealStream(args ...any) error {
	return fmt.Errorf("stream.SealStream: %w", pqs.ErrNotImplemented)
}

// OpenStream is not implemented yet; it returns pqs.ErrNotImplemented.
func OpenStream(args ...any) error {
	return fmt.Errorf("stream.OpenStream: %w", pqs.ErrNotImplemented)
}
