// Package sealbatch seals many small values (database fields) under one wrapped data key.
//
// One X-Wing encapsulation per batch instead of one per field: the batch's random data key is
// wrapped once in a data-key record (packages/go/rotate, 1271 bytes) and every field is
// AES-256-GCM under that key. Each field is bound to its context (table, column, row id) through
// the AEAD associated data, so a ciphertext copied to another row or column does not open.
//
// Field v0, 29 bytes of overhead:
//
//	offset  size   field
//	0       1      version 0x00
//	1       12     nonce (random)
//	13      n+16   AES-256-GCM(data key, nonce, aad, plaintext) || tag
//
//	aad = "PQLF v0" || batch id (16) || u16 len(table) || table
//	                 || u16 len(column) || column || u16 len(row) || row
//
// A batch seals at most MaxFields fields (random 96-bit nonces under one key).
package sealbatch

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/rotate"
)

// Field layout and limits.
const (
	FieldVersion  = 0x00
	NonceLen      = 12
	TagLen        = 16
	FieldOverhead = 1 + NonceLen + TagLen // 29
	MaxFields     = 1 << 24
	maxPart       = 0xFFFF
)

var aadLabel = []byte("PQLF v0")

// Context names where a field lives. All three parts are bound into the ciphertext, so a field
// copied to another row, column or table does not open. Every part must be non-empty (the same
// rule in every SDK): a field sealed without its row could be moved between rows.
type Context struct {
	Table, Column, Row string
}

var errEmptyContext = fmt.Errorf("%w: seal_batch: empty Context part; give the field's table, column and row", pql.ErrKeyset)

// AAD returns the associated data for a field of batch id in ctx. An empty Table, Column or Row
// is an error wrapping pql.ErrKeyset; so is a part longer than 65535 bytes.
func AAD(id [rotate.IDLen]byte, ctx Context) ([]byte, error) {
	if ctx.Table == "" || ctx.Column == "" || ctx.Row == "" {
		return nil, errEmptyContext
	}
	if len(ctx.Table) > maxPart || len(ctx.Column) > maxPart || len(ctx.Row) > maxPart {
		return nil, fmt.Errorf("%w: seal_batch: context part longer than 65535 bytes", pql.ErrKeyset)
	}
	out := make([]byte, 0, len(aadLabel)+rotate.IDLen+6+len(ctx.Table)+len(ctx.Column)+len(ctx.Row))
	out = append(out, aadLabel...)
	out = append(out, id[:]...)
	for _, p := range []string{ctx.Table, ctx.Column, ctx.Row} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(p)))
		out = append(out, p...)
	}
	return out, nil
}

func newAEAD(dk []byte) cipher.AEAD {
	blk, err := aes.NewCipher(dk)
	if err != nil {
		panic("pql: seal_batch: aes key") // unreachable: data keys are 32 bytes
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		panic("pql: seal_batch: gcm")
	}
	return g
}

// Sealer seals the fields of one batch. It is safe for concurrent use.
type Sealer struct {
	id     [rotate.IDLen]byte
	record []byte
	aead   cipher.AEAD
	mu     sync.Mutex
	n      int
}

// New starts a batch: it draws and wraps a fresh data key to the keyset's primary key (a public
// seal keyset is enough).
func New(ks *keyset.Keyset) (*Sealer, error) {
	rec, dk, id, err := rotate.NewDataKey(ks, rotate.KindBatch)
	if err != nil {
		return nil, err
	}
	defer clear(dk)
	return &Sealer{id: id, record: rec, aead: newAEAD(dk)}, nil
}

// ID is the batch id (stable across rotation).
func (s *Sealer) ID() [rotate.IDLen]byte { return s.id }

// Record is the batch's data-key record. Store it once per batch, next to the fields.
func (s *Sealer) Record() []byte { return append([]byte(nil), s.record...) }

// Seal encrypts one field bound to ctx. A Context with an empty part is an error wrapping
// pql.ErrKeyset (Open refuses it with pql.ErrOpen).
func (s *Sealer) Seal(ctx Context, plaintext []byte) ([]byte, error) {
	if len(plaintext) > pql.MaxPlaintext { // also bounds the allocation below
		return nil, fmt.Errorf("%w: seal_batch: plaintext larger than %d bytes", pql.ErrKeyset, pql.MaxPlaintext)
	}
	aad, err := AAD(s.id, ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.n >= MaxFields {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: seal_batch: batch is full (%d fields); start a new batch", pql.ErrKeyset, MaxFields)
	}
	s.n++
	s.mu.Unlock()
	out := make([]byte, 1+NonceLen, FieldOverhead+len(plaintext))
	out[0] = FieldVersion
	rand.Read(out[1:])
	return s.aead.Seal(out, out[1:1+NonceLen], plaintext, aad), nil
}

// Opener opens the fields of one batch. It is safe for concurrent use.
type Opener struct {
	id   [rotate.IDLen]byte
	aead cipher.AEAD
}

// Open unwraps a batch's data-key record. Every failure returns pql.ErrOpen.
func Open(ks *keyset.Keyset, record []byte) (*Opener, error) {
	dk, id, err := rotate.OpenDataKey(ks, record, rotate.KindBatch)
	if err != nil {
		return nil, pql.ErrOpen
	}
	defer clear(dk)
	return &Opener{id: id, aead: newAEAD(dk)}, nil
}

// ID is the batch id.
func (o *Opener) ID() [rotate.IDLen]byte { return o.id }

// Open decrypts one field, which must have been sealed with the same ctx. Every failure (wrong
// context, wrong batch, truncation, bit flip, unknown version) returns pql.ErrOpen and no
// plaintext.
func (o *Opener) Open(ctx Context, field []byte) ([]byte, error) {
	if len(field) < FieldOverhead || len(field) > FieldOverhead+pql.MaxPlaintext || field[0] != FieldVersion {
		return nil, pql.ErrOpen
	}
	aad, err := AAD(o.id, ctx)
	if err != nil {
		return nil, pql.ErrOpen
	}
	pt, err := o.aead.Open(nil, field[1:1+NonceLen], field[1+NonceLen:], aad)
	if err != nil {
		return nil, pql.ErrOpen
	}
	if pt == nil {
		pt = []byte{}
	}
	return pt, nil
}

// Item is one field to seal.
type Item struct {
	Context   Context
	Plaintext []byte
}

// SealBatch seals every item under one new data key and returns the batch's data-key record and
// the sealed fields, in order.
func SealBatch(ks *keyset.Keyset, items []Item) (record []byte, fields [][]byte, err error) {
	if len(items) > MaxFields {
		return nil, nil, fmt.Errorf("%w: seal_batch: more than %d items", pql.ErrKeyset, MaxFields)
	}
	s, err := New(ks)
	if err != nil {
		return nil, nil, err
	}
	fields = make([][]byte, len(items))
	for i, it := range items {
		if fields[i], err = s.Seal(it.Context, it.Plaintext); err != nil {
			return nil, nil, err
		}
	}
	return s.record, fields, nil
}

// OpenBatch opens fields sealed by SealBatch; contexts[i] goes with fields[i]. It is all or
// nothing: any failure returns pql.ErrOpen and no plaintext at all.
func OpenBatch(ks *keyset.Keyset, record []byte, contexts []Context, fields [][]byte) ([][]byte, error) {
	if len(contexts) != len(fields) {
		return nil, pql.ErrOpen
	}
	o, err := Open(ks, record)
	if err != nil {
		return nil, pql.ErrOpen
	}
	out := make([][]byte, len(fields))
	for i, f := range fields {
		if out[i], err = o.Open(contexts[i], f); err != nil {
			for _, p := range out[:i] {
				clear(p)
			}
			return nil, pql.ErrOpen
		}
	}
	return out, nil
}
