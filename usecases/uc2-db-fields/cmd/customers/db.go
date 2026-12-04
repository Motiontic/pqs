package main

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Motiontic/pqs/usecases/uc2-db-fields/migrations"
)

// startDB connects to DATABASE_URL, or starts an embedded Postgres, then migrates. It sets
// app.pool last, so /health turns green only when the schema exists.
func (a *app) startDB(ctx context.Context) error {
	url := os.Getenv("DATABASE_URL")
	mode := "external"
	if url == "" {
		mode = "embedded"
		var err error
		if url, err = a.startEmbedded(); err != nil {
			return err
		}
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
		if attempt >= 30 || ctx.Err() != nil {
			return fmt.Errorf("connect: %w", err)
		}
		time.Sleep(time.Second)
	}
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return err
	}
	a.mu.Lock()
	a.pool, a.dbMode = pool, mode
	a.mu.Unlock()
	log.Printf("%s: database ready (%s)", service, mode)
	return nil
}

func (a *app) startEmbedded() (string, error) {
	dir, err := os.MkdirTemp("", "uc2-pg-")
	if err != nil {
		return "", err
	}
	port := uint32(54329)
	if p, err := strconv.ParseUint(os.Getenv("UC2_PG_PORT"), 10, 16); err == nil && p > 0 {
		port = uint32(p)
	}
	cache := os.Getenv("UC2_PG_CACHE") // reuse downloaded binaries across runs when set
	if cache == "" {
		cache = filepath.Join(dir, "cache")
	}
	cfg := embeddedpostgres.DefaultConfig().
		Port(port).Database("uc2").Username("uc2").Password("uc2-local-only").
		RuntimePath(filepath.Join(dir, "run")).DataPath(filepath.Join(dir, "data")).
		BinariesPath(filepath.Join(dir, "bin")).CachePath(cache).
		StartTimeout(2 * time.Minute).Logger(os.Stderr)
	pg := embeddedpostgres.NewDatabase(cfg)
	if err := pg.Start(); err != nil {
		return "", fmt.Errorf("embedded postgres: %w", err)
	}
	a.mu.Lock()
	a.embedded, a.embeddedDir = pg, dir
	a.mu.Unlock()
	return cfg.GetConnectionURL() + "?sslmode=disable", nil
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
	if a.embedded != nil {
		_ = a.embedded.Stop()
		_ = os.RemoveAll(a.embeddedDir)
	}
}
