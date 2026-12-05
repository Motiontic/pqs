package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Motiontic/pqs/usecases/uc2-db-fields/migrations"
)

// startDB connects to the Postgres server in DATABASE_URL (in Witness: the uc2-postgres service,
// a real PostgreSQL server; the password comes from PGPASSWORD), then migrates. There is no
// embedded or in-process fallback: without DATABASE_URL the service stays unhealthy. It sets
// app.pool last, so /health turns green only when the schema exists.
func (a *app) startDB(ctx context.Context) error {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("DATABASE_URL is not set: uc2 needs a Postgres server")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return fmt.Errorf("bad DATABASE_URL")
	}
	cfg.MaxConns = 16
	var pool *pgxpool.Pool
	for attempt := 0; ; attempt++ {
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			if err = pool.Ping(ctx); err == nil {
				break
			}
			pool.Close()
		}
		if attempt >= 60 || ctx.Err() != nil {
			return fmt.Errorf("connect: %w", err)
		}
		time.Sleep(time.Second)
	}
	var version string
	if err := pool.QueryRow(ctx, "SHOW server_version").Scan(&version); err != nil {
		pool.Close()
		return fmt.Errorf("server version: %w", err)
	}
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return err
	}
	server := fmt.Sprintf("PostgreSQL %s at %s:%d", version, cfg.ConnConfig.Host, cfg.ConnConfig.Port)
	a.mu.Lock()
	a.pool, a.dbMode = pool, server
	a.mu.Unlock()
	log.Printf("%s: database ready (%s)", service, server)
	return nil
}

func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		sql, err := migrations.FS.ReadFile(n)
		if err != nil {
			return err
		}
		if _, err := pool.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("migration %s: %w", n, err)
		}
	}
	return nil
}

func (a *app) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pool != nil {
		a.pool.Close()
	}
}
