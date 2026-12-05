package core

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ErrTooLarge is wrapped by ReadLimit and ReadFileLimit when the input is over its limit.
var ErrTooLarge = errors.New("input over its size limit")

// ReadLimit reads r to the end but never more than limit + 1 bytes, and fails if there were more
// than limit (spec/limits.md: files and streams are read bounded, never whole first).
func ReadLimit(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, limit)
	}
	return b, nil
}

// ReadFileLimit is ReadLimit on the file at path.
func ReadFileLimit(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadLimit(f, limit)
}
