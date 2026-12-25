// Package migrations embeds control-plane PostgreSQL SQL migrations for --migrate-only execution.
package migrations

import "embed"

// Files holds all embedded goose SQL migration scripts in services/control-plane/migrations/.
//
//go:embed *.sql
var Files embed.FS
