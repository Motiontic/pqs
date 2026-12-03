// Package migrations embeds the uc2 schema. Files apply in name order and must be idempotent.
package migrations

import "embed"

// FS holds the *.sql migrations.
//
//go:embed *.sql
var FS embed.FS
