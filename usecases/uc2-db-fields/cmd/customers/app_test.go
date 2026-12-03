package main

import (
	"errors"
	"testing"

	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/rotate"
	sealbatch "github.com/Motiontic/pqs/packages/go/seal_batch"
)

// rotated returns a clone of ks with a new promoted primary (what startRotation stores).
func rotated(t *testing.T, ks *keyset.Keyset) *keyset.Keyset {
	t.Helper()
	next, err := cloneKeyset(ks)
	if err != nil {
		t.Fatal(err)
	}
	kid, err := keyset.Add(next)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyset.Promote(next, kid); err != nil {
		t.Fatal(err)
	}
	return next
}

// dropped returns a clone of ks keeping only its primary (what dropKeys stores).
func dropped(t *testing.T, ks *keyset.Keyset) *keyset.Keyset {
	t.Helper()
	next, err := cloneKeyset(ks)
	if err != nil {
		t.Fatal(err)
	}
	next.Keys = []*keyset.Key{next.Primary()}
	return next
}

func record(t *testing.T, ks *keyset.Keyset) []byte {
	t.Helper()
	s, err := sealbatch.New(ks)
	if err != nil {
		t.Fatal(err)
	}
	return s.Record()
}

func rewrap(t *testing.T, ks *keyset.Keyset, rec []byte) []byte {
	t.Helper()
	out, changed, err := rotate.Rewrap(ks, rec)
	if err != nil || !changed {
		t.Fatalf("rewrap: changed=%v err=%v", changed, err)
	}
	return out
}

// r1-01, rotation start: the reader snapshots ks0, then the rotation stores ks1 and re-wraps
// the record to the new primary before the reader's SELECT. The pre-SELECT snapshot cannot
// open it; the post-SELECT load must.
func TestReadAndOpenRotationStart(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	ks0 := a.ks.Load()
	rec := record(t, ks0)
	ks1 := rotated(t, ks0)
	calls := 0
	o, err := a.readAndOpen(func() ([]byte, error) {
		calls++
		a.ks.Store(ks1) // startRotation
		return rewrap(t, ks1, rec), nil
	})
	if err != nil || o == nil {
		t.Fatalf("open across rotation start: %v", err)
	}
	if calls != 1 {
		t.Fatalf("reads = %d, want 1", calls)
	}
}

// Rotation end: the reader snapshots ks1 (old + new), reads a record still under the old key,
// then dropKeys stores ks2 (new only). The pre-SELECT snapshot must open it.
func TestReadAndOpenRotationDrop(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	ks0 := a.ks.Load()
	rec := record(t, ks0)
	ks1 := rotated(t, ks0)
	a.ks.Store(ks1)
	ks2 := dropped(t, ks1)
	o, err := a.readAndOpen(func() ([]byte, error) {
		defer a.ks.Store(ks2) // dropKeys after the SELECT returned the old-key record
		return rec, nil
	})
	if err != nil || o == nil {
		t.Fatalf("open across key drop: %v", err)
	}
}

// A whole add-and-drop inside one read window: neither snapshot holds the record's key, so it
// must re-read (and then see the re-wrapped record).
func TestReadAndOpenRereadsWhenKeysetMoved(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	ks0 := a.ks.Load()
	ks1 := rotated(t, ks0)
	recMid := rewrap(t, ks1, record(t, ks0)) // under ks1's new primary
	ks2 := rotated(t, dropped(t, ks1))
	ks3 := dropped(t, ks2)           // holds only a key the first read's record never used
	recNew := rewrap(t, ks2, recMid) // the job, with ks2 (old + new), before ks3 drops
	calls := 0
	o, err := a.readAndOpen(func() ([]byte, error) {
		calls++
		if calls == 1 {
			a.ks.Store(ks3)
			return recMid, nil // stale: ks0 lacks its key, ks3 dropped it
		}
		return recNew, nil
	})
	if err != nil || o == nil {
		t.Fatalf("open after re-read: %v", err)
	}
	if calls != 2 {
		t.Fatalf("reads = %d, want 2", calls)
	}
}

// A record no live key opens, with no rotation running, fails at once with errOpen.
func TestReadAndOpenGenuineFailure(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	other, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	foreign := record(t, other.ks.Load())
	calls := 0
	_, err = a.readAndOpen(func() ([]byte, error) { calls++; return foreign, nil })
	if !errors.Is(err, errOpen) || calls != 1 {
		t.Fatalf("err = %v, reads = %d; want errOpen after 1 read", err, calls)
	}
}

// The read's own errors pass through untouched (404 / 500 mapping in the handlers).
func TestReadAndOpenPassesReadErrors(t *testing.T) {
	a, err := newApp()
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("db down")
	if _, err := a.readAndOpen(func() ([]byte, error) { return nil, sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v", err)
	}
}
