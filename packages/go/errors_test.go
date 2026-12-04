package pql_test

import (
	"errors"
	"testing"

	pql "github.com/Motiontic/pql/packages/go"
)

func TestErrorsDistinct(t *testing.T) {
	all := []error{pql.ErrNotImplemented, pql.ErrOpen, pql.ErrVerify, pql.ErrKeyset, pql.ErrPolicy}
	for i, a := range all {
		for j, b := range all {
			if i != j && errors.Is(a, b) {
				t.Fatalf("errors must be distinct: %v is %v", a, b)
			}
		}
	}
}
