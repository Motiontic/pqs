package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Motiontic/pqs/packages/go/keyset"
	"github.com/Motiontic/pqs/packages/go/rotate"
)

// rotation is the state of one rotation job: add a key, promote it, re-wrap every data-key record
// under the old keys, then (optionally) drop the old keys from the keyset. Reads never stop: until
// a record is re-wrapped it still opens with the old key, which stays in the keyset until the end.
type rotation struct {
	State      string    `json:"state"` // running | done | failed
	NewKid     string    `json:"new_kid"`
	OldKids    []string  `json:"old_kids"`
	DropOld    bool      `json:"drop_old"`
	Passes     int       `json:"passes"`
	Seen       int       `json:"seen"`
	Rewrapped  int       `json:"rewrapped"`
	Failed     int       `json:"failed"`
	Remaining  int       `json:"remaining"`
	Orphaned   int       `json:"orphaned"`
	Dropped    []string  `json:"dropped"`
	Error      string    `json:"error,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	DurationMs int64     `json:"duration_ms"`
}

// cloneKeyset deep-copies a private keyset through its private file form (MarshalSecret: Marshal
// writes only the public form), so the live one is never mutated.
func cloneKeyset(ks *keyset.Keyset) (*keyset.Keyset, error) {
	b, err := keyset.MarshalSecret(ks)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return keyset.Load(b)
}

func (a *app) startRotation(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	var req struct {
		DropOld bool `json:"drop_old"`
		DelayMs int  `json:"delay_ms"` // pace the job (a real job is rate-limited); max 200
	}
	if r.ContentLength != 0 {
		if err := decode(r, &req); err != nil {
			fail(w, http.StatusBadRequest, "bad json")
			return
		}
	}
	if req.DelayMs < 0 || req.DelayMs > 200 {
		fail(w, http.StatusBadRequest, "delay_ms must be 0..200")
		return
	}
	a.rotMu.Lock()
	if a.rot != nil && a.rot.State == "running" {
		a.rotMu.Unlock()
		fail(w, http.StatusConflict, "a rotation is already running")
		return
	}
	cur := a.ks.Load()
	next, err := cloneKeyset(cur)
	var kid string
	if err == nil {
		kid, err = keyset.Add(next)
	}
	if err == nil {
		err = keyset.Promote(next, kid)
	}
	if err != nil {
		a.rotMu.Unlock()
		fail(w, http.StatusInternalServerError, "keyset error")
		return
	}
	var old []string
	for _, k := range next.Keys {
		if k.KidHex() != kid {
			old = append(old, k.KidHex())
		}
	}
	// New writes seal to the new primary from here on; the old keys still open.
	a.ks.Store(next)
	st := &rotation{State: "running", NewKid: kid, OldKids: old, DropOld: req.DropOld, Dropped: []string{}, StartedAt: time.Now().UTC()}
	a.rot = st
	snapshot := *st
	a.rotMu.Unlock()

	go a.runRotation(pool, st, time.Duration(req.DelayMs)*time.Millisecond)
	writeJSON(w, http.StatusAccepted, snapshot)
}

func (a *app) rotationStatus(w http.ResponseWriter, _ *http.Request) {
	a.rotMu.Lock()
	defer a.rotMu.Unlock()
	if a.rot == nil {
		writeJSON(w, http.StatusOK, map[string]any{"state": "idle"})
		return
	}
	writeJSON(w, http.StatusOK, a.rot)
}

func (a *app) update(st *rotation, f func(*rotation)) {
	a.rotMu.Lock()
	f(st)
	a.rotMu.Unlock()
}

// pass re-wraps every record still under an old kid, a page at a time, until none is left.
// Records that fail are skipped (and counted) so the pass terminates.
func (a *app) pass(ctx context.Context, pool *pgxpool.Pool, st *rotation, delay time.Duration, failed map[string]bool) error {
	ks := a.ks.Load()
	a.update(st, func(s *rotation) { s.Passes++ })
	for {
		skip := make([][]byte, 0, len(failed))
		for id := range failed {
			skip = append(skip, []byte(id))
		}
		rows, err := pool.Query(ctx, `SELECT id, record FROM uc2_data_keys
			WHERE kid = ANY($1) AND NOT (id = ANY($2)) ORDER BY id LIMIT 200`, st.OldKids, skip)
		if err != nil {
			return err
		}
		type item struct{ id, rec []byte }
		var page []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.rec); err != nil {
				rows.Close()
				return err
			}
			page = append(page, it)
		}
		rows.Close()
		if rows.Err() != nil {
			return rows.Err()
		}
		if len(page) == 0 {
			return nil
		}
		for _, it := range page {
			out, changed, err := rotate.Rewrap(ks, it.rec)
			oldKid, _ := rotate.Kid(it.rec)
			if err == nil && changed {
				newKid, _ := rotate.Kid(out)
				_, err = pool.Exec(ctx, `UPDATE uc2_data_keys SET record = $2, kid = $3, rotated_at = now()
					WHERE id = $1 AND kid = $4`, it.id, out, newKid, oldKid)
			}
			a.update(st, func(s *rotation) {
				s.Seen++
				if err != nil {
					s.Failed++
				} else if changed {
					s.Rewrapped++
				}
			})
			if err != nil {
				failed[string(it.id)] = true
				log.Printf("%s: rewrap failed for one record", service)
			}
			if delay > 0 {
				time.Sleep(delay)
			}
		}
	}
}

func (a *app) runRotation(pool *pgxpool.Pool, st *rotation, delay time.Duration) {
	ctx := context.Background()
	failed := map[string]bool{}
	err := a.pass(ctx, pool, st, delay, failed)
	if err == nil && st.DropOld {
		// Final pass with writers paused (milliseconds): nothing can be sealed to an old key
		// between this pass and the drop. Reads continue throughout.
		a.writeLock.Lock()
		err = a.pass(ctx, pool, st, 0, failed)
		if err == nil {
			var remaining int
			err = pool.QueryRow(ctx, `SELECT count(*) FROM uc2_data_keys WHERE kid = ANY($1)`, st.OldKids).Scan(&remaining)
			a.update(st, func(s *rotation) { s.Remaining = remaining })
			if err == nil && remaining > 0 {
				err = errors.New("records still under old keys; old keys kept")
			}
		}
		if err == nil {
			err = a.dropKeys(st)
		}
		a.writeLock.Unlock()
	}
	var remaining, orphaned int
	if e := pool.QueryRow(ctx, `SELECT count(*) FROM uc2_data_keys WHERE kid = ANY($1)`, st.OldKids).Scan(&remaining); e != nil && err == nil {
		err = e
	}
	known := []string{st.NewKid}
	known = append(known, st.OldKids...)
	if e := pool.QueryRow(ctx, `SELECT count(*) FROM uc2_data_keys WHERE NOT (kid = ANY($1))`, known).Scan(&orphaned); e != nil && err == nil {
		err = e
	}
	a.update(st, func(s *rotation) {
		s.Remaining, s.Orphaned = remaining, orphaned
		s.FinishedAt = time.Now().UTC()
		s.DurationMs = s.FinishedAt.Sub(s.StartedAt).Milliseconds()
		if err != nil {
			s.State, s.Error = "failed", err.Error()
		} else {
			s.State = "done"
		}
	})
	a.rotMu.Lock()
	log.Printf("%s: rotation %s: rewrapped %d, failed %d", service, st.State, st.Rewrapped, st.Failed)
	a.rotMu.Unlock()
}

// dropKeys removes the old keys from the live keyset. After this only re-wrapped records open,
// which is what proves the rotation re-wrapped everything.
func (a *app) dropKeys(st *rotation) error {
	next, err := cloneKeyset(a.ks.Load())
	if err != nil {
		return err
	}
	old := map[string]bool{}
	for _, k := range st.OldKids {
		old[k] = true
	}
	var kept []*keyset.Key
	for _, k := range next.Keys {
		if !old[k.KidHex()] {
			kept = append(kept, k)
		}
	}
	if len(kept) == 0 || next.Primary() == nil || old[next.Primary().KidHex()] {
		return errors.New("refusing to drop the primary")
	}
	next.Keys = kept
	a.ks.Store(next)
	a.update(st, func(s *rotation) { s.Dropped = append([]string(nil), st.OldKids...) })
	return nil
}
