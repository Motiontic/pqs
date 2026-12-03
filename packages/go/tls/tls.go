// Package tls is a stub. It is implemented by the loop that owns packages/*/tls (see loops/).
package tls

import (
	"fmt"

	pqs "github.com/Motiontic/pqs/packages/go"
)

// ServerOptions is not implemented yet; it returns pqs.ErrNotImplemented.
func ServerOptions(args ...any) error {
	return fmt.Errorf("tls.ServerOptions: %w", pqs.ErrNotImplemented)
}

// ClientConfig is not implemented yet; it returns pqs.ErrNotImplemented.
func ClientConfig(args ...any) error {
	return fmt.Errorf("tls.ClientConfig: %w", pqs.ErrNotImplemented)
}
