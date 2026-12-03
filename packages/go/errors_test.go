package pqs_test

import (
	"errors"
	"testing"

	pqs "github.com/Motiontic/pqs/packages/go"
)

func TestErrorsDistinct(t *testing.T) {
	all := []error{pqs.ErrNotImplemented, pqs.ErrOpen, pqs.ErrVerify, pqs.ErrKeyset, pqs.ErrPolicy}
	for i, a := range all {
		for j, b := range all {
			if i != j && errors.Is(a, b) {
				t.Fatalf("errors must be distinct: %v is %v", a, b)
			}
		}
	}
}
