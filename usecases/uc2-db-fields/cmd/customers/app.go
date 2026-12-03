package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/rotate"
	sealbatch "github.com/Motiontic/pqs/packages/go/seal_batch"
)

const (
	table       = "customers"
	maxRows     = 20000
	maxBodySize = 16 << 20
)

var (
	columns = []string{"name", "email", "ssn"}
	idRE    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
)

type app struct {
	mu          sync.Mutex
	pool        *pgxpool.Pool
	dbMode      string
	dbErr       error
	embedded    *embeddedpostgres.EmbeddedPostgres
	embeddedDir string

	ks atomic.Pointer[keyset.Keyset]
	// Writers hold the read side while they seal and insert; dropping old keys after rotation
	// takes the write side for its final pass, so no batch can land under a dropped key.
	writeLock sync.RWMutex

	rotMu sync.Mutex
	rot   *rotation
}

func newApp() (*app, error) {
	ks, err := keyset.Create(keyset.Seal)
	if err != nil {
		return nil, err
	}
	a := &app{}
	a.ks.Store(ks)
	return a, nil
}

func (a *app) db() *pgxpool.Pool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pool
}

func (a *app) setDBError(err error) {
	a.mu.Lock()
	a.dbErr = err
	a.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", a.health)
	mux.HandleFunc("POST /customers", a.needDB(a.createCustomers))
	mux.HandleFunc("GET /customers/{id}", a.needDB(a.getCustomer))
	mux.HandleFunc("GET /customers/{id}/raw", a.needDB(a.rawCustomer))
	mux.HandleFunc("GET /batches/{id}", a.needDB(a.getBatch))
	mux.HandleFunc("POST /rotate", a.needDB(a.startRotation))
	mux.HandleFunc("GET /rotate", a.rotationStatus)
	mux.HandleFunc("GET /keys", a.needDB(a.keys))
	mux.HandleFunc("POST /tamper", a.needDB(a.tamper))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fail(w, http.StatusNotFound, "not found") })
	return mux
}

func (a *app) needDB(h func(http.ResponseWriter, *http.Request, *pgxpool.Pool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pool := a.db()
		if pool == nil {
			fail(w, http.StatusServiceUnavailable, "database not ready")
			return
		}
		h(w, r, pool)
	}
}

func (a *app) health(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	ready, mode, dbErr := a.pool != nil, a.dbMode, a.dbErr
	a.mu.Unlock()
	if !ready {
		body := map[string]any{"ok": false, "service": service, "db": "starting"}
		if dbErr != nil {
			body["db"] = "failed"
		}
		writeJSON(w, http.StatusServiceUnavailable, body)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": service, "db": mode, "primary_kid": a.ks.Load().Primary().KidHex()})
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBodySize))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

type customer struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	SSN   string `json:"ssn"`
}

func (c customer) values() [3]string { return [3]string{c.Name, c.Email, c.SSN} }

func ctxFor(row, column string) sealbatch.Context {
	return sealbatch.Context{Table: table, Column: column, Row: row}
}

// createCustomers seals every field of the import as one batch: one data-key record, 3 fields
// per row. The response reports the storage overhead of the batch.
func (a *app) createCustomers(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	var req struct {
		Customers []customer `json:"customers"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, "bad json")
		return
	}
	if n := len(req.Customers); n == 0 || n > maxRows {
		fail(w, http.StatusBadRequest, fmt.Sprintf("need 1..%d customers", maxRows))
		return
	}
	seen := map[string]bool{}
	for _, c := range req.Customers {
		if !idRE.MatchString(c.ID) || seen[c.ID] {
			fail(w, http.StatusBadRequest, "bad or duplicate customer id")
			return
		}
		seen[c.ID] = true
	}

	a.writeLock.RLock()
	defer a.writeLock.RUnlock()
	ks := a.ks.Load()

	t0 := time.Now()
	s, err := sealbatch.New(ks)
	if err != nil {
		fail(w, http.StatusInternalServerError, "seal failed")
		return
	}
	wrapDur := time.Since(t0)
	rows := make([][]any, 0, len(req.Customers))
	var plainBytes, fieldBytes int
	id := s.ID()
	for _, c := range req.Customers {
		row := []any{c.ID, id[:]}
		for i, v := range c.values() {
			f, err := s.Seal(ctxFor(c.ID, columns[i]), []byte(v))
			if err != nil {
				fail(w, http.StatusInternalServerError, "seal failed")
				return
			}
			plainBytes += len(v)
			fieldBytes += len(f)
			row = append(row, f)
		}
		rows = append(rows, row)
	}
	sealDur := time.Since(t0)
	baseDur := classicalBaseline(req.Customers)

	rec := s.Record()
	kid, _ := rotate.Kid(rec)
	ctx := r.Context()
	tx, err := pool.Begin(ctx)
	if err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `INSERT INTO uc2_data_keys (id, record, kid) VALUES ($1, $2, $3)`, id[:], rec, kid); err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"uc2_customers"}, []string{"id", "batch_id", "name", "email", "ssn"}, pgx.CopyFromRows(rows)); err != nil {
		fail(w, http.StatusConflict, "insert failed (duplicate id?)")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}

	nFields := 3 * len(req.Customers)
	// Baseline: the same fields under classical AES-256-GCM with a random nonce (nonce || ct ||
	// tag, 28 bytes per field) and no post-quantum key wrap. Batch mode adds the data-key record
	// once per batch and one version byte per field.
	baseline := plainBytes + nFields*(sealbatch.NonceLen+sealbatch.TagLen)
	stored := fieldBytes + len(rec)
	writeJSON(w, http.StatusCreated, map[string]any{
		"batch_id":             hex.EncodeToString(id[:]),
		"kid":                  kid,
		"rows":                 len(req.Customers),
		"fields":               nFields,
		"data_keys":            1,
		"plaintext_bytes":      plainBytes,
		"field_bytes":          fieldBytes,
		"record_bytes":         len(rec),
		"stored_bytes":         stored,
		"baseline_bytes":       baseline,
		"per_field_seal_bytes": plainBytes + nFields*1195,
		"overhead_vs_baseline": float64(stored-baseline) / float64(baseline),
		"seal_ms":              ms(sealDur),
		"wrap_ms":              ms(wrapDur),
		"baseline_ms":          ms(baseDur),
	})
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// classicalBaseline times AES-256-GCM over the same fields with one random key (no KEM).
func classicalBaseline(cs []customer) time.Duration {
	t0 := time.Now()
	key := make([]byte, 32)
	rand.Read(key)
	blk, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(blk)
	nonce := make([]byte, 12)
	for _, c := range cs {
		for i, v := range c.values() {
			rand.Read(nonce)
			_ = g.Seal(nil, nonce, []byte(v), []byte(c.ID+"/"+columns[i]))
		}
	}
	return time.Since(t0)
}

type storedRow struct {
	id      string
	batchID []byte
	record  []byte
	fields  [3][]byte
}

func loadRow(ctx context.Context, pool *pgxpool.Pool, id string) (*storedRow, error) {
	var s storedRow
	err := pool.QueryRow(ctx, `SELECT c.id, c.batch_id, k.record, c.name, c.email, c.ssn
		FROM uc2_customers c JOIN uc2_data_keys k ON k.id = c.batch_id WHERE c.id = $1`, id).
		Scan(&s.id, &s.batchID, &s.record, &s.fields[0], &s.fields[1], &s.fields[2])
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// openRow opens a row's fields with an already-unwrapped data key (see readAndOpen).
func openRow(o *sealbatch.Opener, s *storedRow) (*customer, error) {
	var vals [3]string
	for i, f := range s.fields {
		pt, err := o.Open(ctxFor(s.id, columns[i]), f)
		if err != nil {
			return nil, err
		}
		vals[i] = string(pt)
	}
	return &customer{ID: s.id, Name: vals[0], Email: vals[1], SSN: vals[2]}, nil
}

// errOpen marks a data-key record that no live keyset could open (tampered or foreign).
var errOpen = errors.New("open failed")

// maxOpenAttempts bounds how many times readAndOpen re-reads a record while the keyset moves.
const maxOpenAttempts = 3

// readAndOpen reads a data-key record and unwraps it with the live keyset, without racing a
// rotation. Neither load order is safe alone: a keyset loaded before the SELECT can miss a key
// added since (rotation start: records are re-wrapped to the new primary right after it is
// stored), and one loaded after can miss a key dropped since (rotation end: old keys go only
// after every re-wrap committed). So it opens with the pre-SELECT snapshot, falls back to a
// fresh post-SELECT load, and if the keyset moved during the read but neither opened (a whole
// add-and-drop inside the window) it reads again. A failure while the keyset did not move is
// genuine and returns errOpen at once. read's own errors (no rows, db) pass through unchanged.
func (a *app) readAndOpen(read func() ([]byte, error)) (*sealbatch.Opener, error) {
	for attempt := 0; attempt < maxOpenAttempts; attempt++ {
		before := a.ks.Load()
		rec, err := read()
		if err != nil {
			return nil, err
		}
		if o, err := sealbatch.Open(before, rec); err == nil {
			return o, nil
		}
		after := a.ks.Load()
		if after == before {
			return nil, errOpen
		}
		if o, err := sealbatch.Open(after, rec); err == nil {
			return o, nil
		}
	}
	return nil, errOpen
}

func (a *app) getCustomer(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	var s *storedRow
	o, err := a.readAndOpen(func() ([]byte, error) {
		var err error
		if s, err = loadRow(r.Context(), pool, r.PathValue("id")); err != nil {
			return nil, err
		}
		return s.record, nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "no such customer")
		return
	} else if errors.Is(err, errOpen) {
		fail(w, http.StatusUnprocessableEntity, "open failed")
		return
	} else if err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	c, err := openRow(o, s)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, "open failed")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *app) rawCustomer(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	s, err := loadRow(r.Context(), pool, r.PathValue("id"))
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "no such customer")
		return
	} else if err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	kid, _ := rotate.Kid(s.record)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": s.id, "batch_id": hex.EncodeToString(s.batchID), "kid": kid,
		"name": hex.EncodeToString(s.fields[0]), "email": hex.EncodeToString(s.fields[1]), "ssn": hex.EncodeToString(s.fields[2]),
	})
}

// getBatch opens every row of a batch with a single record unwrap (one X-Wing decapsulation).
func (a *app) getBatch(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	bid, err := hex.DecodeString(r.PathValue("id"))
	if err != nil || len(bid) != rotate.IDLen {
		fail(w, http.StatusBadRequest, "bad batch id")
		return
	}
	ctx := r.Context()
	var rec []byte
	o, err := a.readAndOpen(func() ([]byte, error) {
		rec = nil
		err := pool.QueryRow(ctx, `SELECT record FROM uc2_data_keys WHERE id = $1`, bid).Scan(&rec)
		return rec, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, http.StatusNotFound, "no such batch")
		return
	} else if errors.Is(err, errOpen) {
		fail(w, http.StatusUnprocessableEntity, "open failed")
		return
	} else if err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	rows, err := pool.Query(ctx, `SELECT id, name, email, ssn FROM uc2_customers WHERE batch_id = $1 ORDER BY id`, bid)
	if err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()
	var out []*customer
	for rows.Next() {
		s := storedRow{batchID: bid, record: rec}
		if err := rows.Scan(&s.id, &s.fields[0], &s.fields[1], &s.fields[2]); err != nil {
			fail(w, http.StatusInternalServerError, "db error")
			return
		}
		c, err := openRow(o, &s)
		if err != nil {
			fail(w, http.StatusUnprocessableEntity, "open failed")
			return
		}
		out = append(out, c)
	}
	if rows.Err() != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"batch_id": hex.EncodeToString(bid), "rows": out})
}

func (a *app) keys(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	ks := a.ks.Load()
	var kids []map[string]string
	for _, k := range ks.Keys {
		kids = append(kids, map[string]string{"kid": k.KidHex(), "status": string(k.Status)})
	}
	counts := map[string]int{}
	rows, err := pool.Query(r.Context(), `SELECT kid, count(*) FROM uc2_data_keys GROUP BY kid`)
	if err != nil {
		fail(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if rows.Scan(&k, &n) == nil {
			counts[k] = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"primary": ks.Primary().KidHex(), "keys": kids, "data_keys_by_kid": counts})
}

// tamper plays a database-level attacker for the scenario: it moves ciphertext around without
// any key. Column names are whitelisted.
func (a *app) tamper(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	var req struct {
		Op       string `json:"op"`
		From     string `json:"from"`
		To       string `json:"to"`
		Column   string `json:"column"`
		ToColumn string `json:"to_column"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, http.StatusBadRequest, "bad json")
		return
	}
	col := func(c string) (string, bool) {
		for _, x := range columns {
			if x == c {
				return x, true
			}
		}
		return "", false
	}
	var sql string
	var args []any
	switch req.Op {
	case "move": // copy column `column` of row `from` into column `to_column` (default same) of row `to`
		src, ok1 := col(req.Column)
		if req.ToColumn == "" {
			req.ToColumn = req.Column
		}
		dst, ok2 := col(req.ToColumn)
		if !ok1 || !ok2 {
			fail(w, http.StatusBadRequest, "bad column")
			return
		}
		sql = fmt.Sprintf(`UPDATE uc2_customers SET %s = (SELECT %s FROM uc2_customers WHERE id = $1) WHERE id = $2`, dst, src)
		args = []any{req.From, req.To}
	case "swap_batch": // point row `to` at the data key of row `from`'s batch
		sql = `UPDATE uc2_customers SET batch_id = (SELECT batch_id FROM uc2_customers WHERE id = $1) WHERE id = $2`
		args = []any{req.From, req.To}
	case "truncate": // drop the last byte of column `column` of row `to`
		c, ok := col(req.Column)
		if !ok {
			fail(w, http.StatusBadRequest, "bad column")
			return
		}
		sql = fmt.Sprintf(`UPDATE uc2_customers SET %s = substring(%s from 1 for length(%s) - 1) WHERE id = $1`, c, c, c)
		args = []any{req.To}
	default:
		fail(w, http.StatusBadRequest, "op must be move, swap_batch or truncate")
		return
	}
	tag, err := pool.Exec(r.Context(), sql, args...)
	if err != nil {
		fail(w, http.StatusBadRequest, "tamper failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rows_affected": tag.RowsAffected()})
}

func init() { log.SetFlags(log.LstdFlags | log.LUTC) }
