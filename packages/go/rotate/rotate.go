// Package rotate implements PQL data-key records and the rotation step that re-wraps them.
//
// Batch sealing (packages/go/seal_batch) and streams (packages/go/stream) encrypt data under a
// random 32-byte data key. The data key is stored next to the data in a data-key record: the
// record is the only part that depends on a keyset key, so rotating the keyset re-wraps records
// and never touches the bulk data.
//
// Data-key record v0 ("PQLK"), integers big-endian:
//
//	offset  size  field
//	0       4     magic "PQLK"
//	4       1     version 0x00
//	5       1     kind: 0x01 batch, 0x02 stream
//	6       16    id (random; stable across rotation)
//	22      1249  PQL1 envelope (spec/envelope.md) of: record[0:22] || data key (32)
//
// Total 1271 bytes. The envelope plaintext repeats the 22-byte prefix, so the id and kind cannot
// be changed without the open failing, and a record cannot be moved to another batch or stream.
// The wrapping is plain seal/open (packages/go/seal); PQL never implements crypto math.
//
// The fixed record length only fits a PQL-DEFAULT envelope, so v0 records are wrapped only to a
// PQL-DEFAULT primary key: NewDataKey and Rewrap refuse a keyset whose primary is PQL-HIGH or
// PQL-CNSA before sealing anything. Records under PQL-DEFAULT keys still open from a keyset that
// also holds keys of other suites.
//
// FIPS mode (package fips) refuses PQL-DEFAULT sealing, so data-key records, and with them
// seal_batch and stream, are unavailable in FIPS mode: NewDataKey and Rewrap fail with an error
// wrapping pql.ErrKeyset that names FIPS mode, and records do not open (pql.ErrOpen).
package rotate

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/internal/core"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/seal"
)

// Kind is the kind of data a record's key encrypts.
type Kind byte

// Record kinds.
const (
	KindBatch  Kind = 0x01
	KindStream Kind = 0x02
)

// Record layout.
const (
	Version     = 0x00
	IDLen       = 16
	DataKeyLen  = 32
	PrefixLen   = 4 + 1 + 1 + IDLen             // 22
	envelopeLen = 1195 + PrefixLen + DataKeyLen // 1249
	RecordLen   = PrefixLen + envelopeLen       // 1271
	kidOffset   = PrefixLen + 7                 // kid inside the envelope
	kidLen      = 8
)

var magic = []byte("PQLK")

// NewDataKey draws a fresh data key and id and wraps them to the keyset's primary key. A public
// (encrypt-only) seal keyset is enough. The caller must zero dataKey when done with it.
func NewDataKey(ks *keyset.Keyset, kind Kind) (record, dataKey []byte, id [IDLen]byte, err error) {
	if kind != KindBatch && kind != KindStream {
		return nil, nil, id, errKind
	}
	if err := defaultPrimary(ks); err != nil {
		return nil, nil, id, err
	}
	rand.Read(id[:])
	dataKey = make([]byte, DataKeyLen)
	rand.Read(dataKey)
	prefix := make([]byte, 0, PrefixLen)
	prefix = append(prefix, magic...)
	prefix = append(prefix, Version, byte(kind))
	prefix = append(prefix, id[:]...)
	pt := append(append(make([]byte, 0, PrefixLen+DataKeyLen), prefix...), dataKey...)
	env, err := seal.Seal(ks, pt)
	clear(pt)
	if err != nil {
		clear(dataKey)
		return nil, nil, id, err
	}
	return append(prefix, env...), dataKey, id, nil
}

// OpenDataKey unwraps a record of the expected kind. Every failure returns pql.ErrOpen.
func OpenDataKey(ks *keyset.Keyset, record []byte, kind Kind) (dataKey []byte, id [IDLen]byte, err error) {
	pt, err := unwrap(ks, record)
	if err != nil || record[5] != byte(kind) {
		clear(pt)
		return nil, id, pql.ErrOpen
	}
	copy(id[:], record[6:PrefixLen])
	dataKey = append([]byte(nil), pt[PrefixLen:]...)
	clear(pt)
	return dataKey, id, nil
}

// unwrap checks the record framing, opens the envelope and checks the bound prefix.
func unwrap(ks *keyset.Keyset, record []byte) ([]byte, error) {
	if len(record) != RecordLen || !bytes.Equal(record[:4], magic) || record[4] != Version {
		return nil, pql.ErrOpen
	}
	if k := Kind(record[5]); k != KindBatch && k != KindStream {
		return nil, pql.ErrOpen
	}
	pt, err := seal.Open(ks, record[PrefixLen:])
	if err != nil {
		return nil, pql.ErrOpen
	}
	if len(pt) != PrefixLen+DataKeyLen || subtle.ConstantTimeCompare(pt[:PrefixLen], record[:PrefixLen]) != 1 {
		clear(pt)
		return nil, pql.ErrOpen
	}
	return pt, nil
}

// defaultPrimary checks that the keyset's primary key is PQL-DEFAULT: a v0 record has room only
// for a PQL-DEFAULT envelope.
func defaultPrimary(ks *keyset.Keyset) error {
	if !core.SealSuiteAllowed(keyset.SuiteDefault) {
		return errFIPS
	}
	if p := ks.Primary(); p != nil && p.Suite != keyset.SuiteDefault {
		return errSuite
	}
	return nil
}

// ID returns the id of a well-formed record (not authenticated: OpenDataKey checks it).
func ID(record []byte) ([IDLen]byte, bool) {
	var id [IDLen]byte
	if len(record) != RecordLen || !bytes.Equal(record[:4], magic) || record[4] != Version {
		return id, false
	}
	copy(id[:], record[6:PrefixLen])
	return id, true
}

// Kid returns the lowercase-hex kid of the keyset key that wraps the record.
func Kid(record []byte) (string, bool) {
	if _, ok := ID(record); !ok {
		return "", false
	}
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, 2*kidLen)
	for _, b := range record[kidOffset : kidOffset+kidLen] {
		out = append(out, hexd[b>>4], hexd[b&15])
	}
	return string(out), true
}

// Rewrap re-wraps a record's data key to the keyset's current primary key. The id, kind and data
// key are unchanged, so the data the record protects stays readable without being touched. A
// record already wrapped to the primary is returned unchanged with changed == false. The keyset
// must hold the secret of the key that wrapped the record; a record that does not open returns
// pql.ErrOpen. The output is a fresh envelope (new KEM encapsulation and nonce).
func Rewrap(ks *keyset.Keyset, record []byte) (out []byte, changed bool, err error) {
	pt, err := unwrap(ks, record)
	if err != nil {
		return nil, false, err
	}
	defer clear(pt)
	primary := ks.Primary()
	if primary == nil {
		return nil, false, errNoPrimary
	}
	if bytes.Equal(record[kidOffset:kidOffset+kidLen], primary.Kid[:]) {
		return append([]byte(nil), record...), false, nil
	}
	if err := defaultPrimary(ks); err != nil {
		return nil, false, err
	}
	env, err := seal.Seal(ks, pt)
	if err != nil {
		return nil, false, err
	}
	return append(append(make([]byte, 0, RecordLen), record[:PrefixLen]...), env...), true, nil
}

// Stats counts what a RewrapAll pass did.
type Stats struct {
	Seen, Rewrapped, Failed int
}

// RewrapAll is the rotation job over a set of records: for each record not yet wrapped to the
// primary it calls Rewrap and hands the new record to store. It never stops at one bad record:
// failures are counted and the first error is returned after the pass. Records are processed one
// at a time, so readers can keep opening old or new records while it runs.
func RewrapAll(ks *keyset.Keyset, records func(yield func(record []byte) bool), store func(old, updated []byte) error) (Stats, error) {
	var st Stats
	var first error
	records(func(rec []byte) bool {
		st.Seen++
		out, changed, err := Rewrap(ks, rec)
		if err == nil && changed {
			err = store(rec, out)
			if err == nil {
				st.Rewrapped++
			}
		}
		if err != nil {
			st.Failed++
			if first == nil {
				first = err
			}
		}
		return true
	})
	return st, first
}

type rotateError string

func (e rotateError) Error() string { return string(e) }
func (e rotateError) Unwrap() error { return pql.ErrKeyset }

const (
	errKind      = rotateError("pql: rotate: unknown data-key kind")
	errNoPrimary = rotateError("pql: rotate: keyset has no primary key")
	errSuite     = rotateError("pql: rotate: data-key records v0 need a PQL-DEFAULT primary key")
	errFIPS      = rotateError("pql: rotate: FIPS mode refuses data-key records v0 (they need a PQL-DEFAULT key); seal_batch, stream and rotate are unavailable in FIPS mode")
)
