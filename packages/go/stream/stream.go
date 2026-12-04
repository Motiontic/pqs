// Package stream seals and opens large data as a chunked AEAD stream.
//
// Stream v0 ("PQLS" construction), integers big-endian:
//
//	stream  = record || chunk_0 || ... || chunk_last
//	record  = data-key record of kind stream (packages/go/rotate, 1271 bytes)
//	chunk_i = AES-256-GCM(data key, nonce_i, aad, plaintext_i) || tag (16)
//	nonce_i = 0x00 * 7 || u32(i) || final   (final = 0x01 on the last chunk, else 0x00)
//	aad     = record[0:22]  ("PQLK" || version || kind || stream id)
//
// Every chunk except the last carries exactly ChunkSize (64 KiB) of plaintext; the last carries
// 0..ChunkSize-1 bytes (an exact multiple of 64 KiB ends with an empty final chunk). The chunk
// index and the final flag are in the nonce, so reordered, swapped, dropped or duplicated chunks
// and a stream cut at any point fail. Rotation re-wraps only the record (rotate.Rewrap on the
// first rotate.RecordLen bytes); the chunks never change.
//
// A reader releases a chunk's plaintext only after its tag verifies, but a stream is only complete
// when Read returns io.EOF: on pql.ErrOpen discard everything already read (write to a temporary
// file and rename it on success).
package stream

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	pql "github.com/Motiontic/pqs/packages/go"
	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/rotate"
)

// Layout.
const (
	ChunkSize    = 64 * 1024
	TagLen       = 16
	NonceLen     = 12
	HeaderLen    = rotate.RecordLen
	maxChunkWire = ChunkSize + TagLen
	maxChunks    = math.MaxUint32
)

func newAEAD(dk []byte) cipher.AEAD {
	blk, err := aes.NewCipher(dk)
	if err != nil {
		panic("pql: stream: aes key") // unreachable: data keys are 32 bytes
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		panic("pql: stream: gcm")
	}
	return g
}

func nonce(i uint64, final bool) []byte {
	n := make([]byte, NonceLen)
	binary.BigEndian.PutUint32(n[7:11], uint32(i))
	if final {
		n[11] = 1
	}
	return n
}

// Writer seals a stream. Close writes the final chunk; it does not close the underlying writer.
type Writer struct {
	w      io.Writer
	aead   cipher.AEAD
	aad    []byte
	buf    []byte
	out    []byte
	index  uint64
	err    error
	closed bool
}

// NewWriter writes the stream's data-key record to w (wrapped to the keyset's primary key; a
// public seal keyset is enough) and returns a writer for the plaintext.
func NewWriter(ks *keyset.Keyset, w io.Writer) (*Writer, error) {
	rec, dk, _, err := rotate.NewDataKey(ks, rotate.KindStream)
	if err != nil {
		return nil, err
	}
	defer clear(dk)
	if _, err := w.Write(rec); err != nil {
		return nil, err
	}
	return &Writer{
		w: w, aead: newAEAD(dk), aad: append([]byte(nil), rec[:rotate.PrefixLen]...),
		buf: make([]byte, 0, ChunkSize), out: make([]byte, 0, maxChunkWire),
	}, nil
}

func (sw *Writer) flush(final bool) error {
	if sw.index >= maxChunks {
		return fmt.Errorf("%w: stream: too many chunks", pql.ErrKeyset)
	}
	sw.out = sw.aead.Seal(sw.out[:0], nonce(sw.index, final), sw.buf, sw.aad)
	clear(sw.buf)
	sw.buf = sw.buf[:0]
	sw.index++
	_, err := sw.w.Write(sw.out)
	return err
}

// Write buffers p and writes every full chunk. A full chunk is held back until more data or Close
// arrives, because only Close knows which chunk is the last.
func (sw *Writer) Write(p []byte) (int, error) {
	if sw.err != nil {
		return 0, sw.err
	}
	if sw.closed {
		return 0, errors.New("pql: stream: write after close")
	}
	n := 0
	for len(p) > 0 {
		if len(sw.buf) == ChunkSize {
			if sw.err = sw.flush(false); sw.err != nil {
				return n, sw.err
			}
		}
		k := copy(sw.buf[len(sw.buf):ChunkSize], p)
		sw.buf = sw.buf[:len(sw.buf)+k]
		p = p[k:]
		n += k
	}
	return n, nil
}

// Close seals the remaining data as the final chunk (an empty one after a full chunk).
func (sw *Writer) Close() error {
	if sw.err != nil {
		return sw.err
	}
	if sw.closed {
		return nil
	}
	sw.closed = true
	if len(sw.buf) == ChunkSize {
		if sw.err = sw.flush(false); sw.err != nil {
			return sw.err
		}
	}
	sw.err = sw.flush(true)
	return sw.err
}

// Reader opens a stream. Read returns pql.ErrOpen on any failure (truncation, reorder, swap, bit
// flip, trailing data) and io.EOF only after the final chunk verified.
type Reader struct {
	r     io.Reader
	aead  cipher.AEAD
	aad   []byte
	wire  []byte
	pbuf  []byte
	plain []byte
	index uint64
	done  bool
	err   error
}

// NewReader reads and unwraps the stream's data-key record. A record that does not open returns
// pql.ErrOpen.
func NewReader(ks *keyset.Keyset, r io.Reader) (*Reader, error) {
	rec := make([]byte, rotate.RecordLen)
	if _, err := io.ReadFull(r, rec); err != nil {
		return nil, pql.ErrOpen
	}
	dk, _, err := rotate.OpenDataKey(ks, rec, rotate.KindStream)
	if err != nil {
		return nil, pql.ErrOpen
	}
	defer clear(dk)
	return &Reader{r: r, aead: newAEAD(dk), aad: rec[:rotate.PrefixLen], wire: make([]byte, maxChunkWire), pbuf: make([]byte, 0, ChunkSize)}, nil
}

func (sr *Reader) next() error {
	if sr.index >= maxChunks {
		return pql.ErrOpen
	}
	n, err := io.ReadFull(sr.r, sr.wire[:maxChunkWire])
	final := false
	switch {
	case err == nil:
	case errors.Is(err, io.ErrUnexpectedEOF):
		final = true
	case errors.Is(err, io.EOF):
		return pql.ErrOpen // cut at a chunk boundary: no final chunk
	default:
		return pql.ErrOpen
	}
	if n < TagLen {
		return pql.ErrOpen
	}
	pt, err := sr.aead.Open(sr.pbuf[:0], nonce(sr.index, final), sr.wire[:n], sr.aad)
	if err != nil {
		// A full-size final chunk is never valid; a full chunk that fails as non-final is an error
		// either way.
		return pql.ErrOpen
	}
	sr.index++
	if final {
		sr.done = true
	}
	sr.plain = pt
	return nil
}

// Read returns verified plaintext.
func (sr *Reader) Read(p []byte) (int, error) {
	for len(sr.plain) == 0 {
		if sr.err != nil {
			return 0, sr.err
		}
		if sr.done {
			return 0, io.EOF
		}
		if err := sr.next(); err != nil {
			sr.err = pql.ErrOpen
			return 0, sr.err
		}
	}
	n := copy(p, sr.plain)
	sr.plain = sr.plain[n:]
	return n, nil
}

// SealStream seals all of src to dst and returns the number of plaintext bytes.
func SealStream(ks *keyset.Keyset, dst io.Writer, src io.Reader) (int64, error) {
	w, err := NewWriter(ks, dst)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(w, src)
	if err != nil {
		return n, err
	}
	return n, w.Close()
}

// OpenStream opens all of src to dst and returns the number of plaintext bytes written. On
// pql.ErrOpen the bytes already written to dst must be discarded.
func OpenStream(ks *keyset.Keyset, dst io.Writer, src io.Reader) (int64, error) {
	r, err := NewReader(ks, src)
	if err != nil {
		return 0, err
	}
	return io.Copy(dst, r)
}
