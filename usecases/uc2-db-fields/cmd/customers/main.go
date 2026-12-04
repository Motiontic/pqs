// Command customers is the uc2 service: customer PII fields sealed with PQL seal_batch in Postgres.
//
// Every customer row's name, email and ssn are seal_batch fields bound to ("customers", column,
// row id); a whole import is one batch with one data-key record in uc2_data_keys. Rotation adds a
// keyset key, promotes it and re-wraps the data-key records in the background while reads and
// writes keep going.
//
// Postgres: the server in DATABASE_URL (in Witness, the uc2-postgres service runs a real
// PostgreSQL server; PGPASSWORD is a Witness secret). There is no embedded fallback. /health
// answers 200 only once the database is migrated, and reports the server version.
//
// The seal keyset is generated in memory at start-up (test keys never leave the sandbox).
//
// Routes (JSON):
//
//	GET  /health
//	POST /customers               {"customers":[{"id","name","email","ssn"}]} -> one batch
//	GET  /customers/{id}          decrypted row (422 when it does not open)
//	GET  /customers/{id}/raw      stored bytes (hex), batch id, wrapping kid
//	GET  /batches/{id}            every row of a batch, opened with one record unwrap
//	POST /rotate                  {"drop_old":true} start the rotation job (202)
//	GET  /rotate                  job status
//	GET  /keys                    keyset kids and data-key counts per kid
//	POST /tamper                  test-only attacker: copy ciphertext between rows/columns or
//	                              point a row at another batch (the service is internal-only)
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const service = "uc2-customers"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8201"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app, err := newApp()
	if err != nil {
		log.Fatalf("%s: %v", service, err)
	}
	go func() {
		if err := app.startDB(ctx); err != nil {
			log.Printf("%s: database failed: %v", service, err)
			app.setDBError(err)
		}
	}()

	srv := &http.Server{Addr: "0.0.0.0:" + port, Handler: app.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	log.Printf("%s listening on :%s", service, port)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("%s: %v", service, err)
	}
	app.close()
}
