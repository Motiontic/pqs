package pqs_test

import (
	"errors"
	"testing"

	pqs "github.com/Motiontic/pqs/packages/go"
)

func TestErrorsDistinct(t *testing.T) {
	if errors.Is(pqs.ErrOpen, pqs.ErrVerify) || errors.Is(pqs.ErrNotImplemented, pqs.ErrOpen) || errors.Is(pqs.ErrNotImplemented, pqs.ErrVerify) {
		t.Fatal("errors must be distinct")
	}
}
