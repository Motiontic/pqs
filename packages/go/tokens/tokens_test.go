// Stub test. The loop that implements this package replaces this file.
package tokens

import (
	"errors"
	"testing"

	pqs "github.com/Motiontic/pqs/packages/go"
)

func TestStubs(t *testing.T) {
	for name, fn := range map[string]func(...any) error{
		"Issue": Issue,
		"Check": Check,
	} {
		if err := fn(); !errors.Is(err, pqs.ErrNotImplemented) {
			t.Errorf("%s: want ErrNotImplemented, got %v", name, err)
		}
	}
}
