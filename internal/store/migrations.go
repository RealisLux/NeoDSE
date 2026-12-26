// File purpose: Applies the embedded controller schema and its ordered upgrades.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var errUpgradeRequired = errors.New("database upgrade required, start the controller and unlock it if encrypted before running maintenance")

// Pin the connection so an unsuccessful open cannot checkpoint a newer
// database's committed WAL pages into its main file when the pool closes.
func migrate(ctx context.Context, db *sql.DB, mode openMode, files fs.FS) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := applyMigrations(ctx, conn, mode, files); err != nil {
		return errors.Join(err, conn.Raw(func(raw any) error {
			_, err := raw.(driver.Conn).Raw().Config(sqlite3.DBCONFIG_NO_CKPT_ON_CLOSE, true)
			return err
		}))
	}
	return nil
}

// The immediate transaction covers the history read through the last version
// insert. A second opener must see the first one's committed work.
func applyMigrations(ctx context.Context, conn *sql.Conn, mode openMode, files fs.FS) error {
	entries, err := fs.ReadDir(files, "migrations")
	if err != nil {
		return fmt.Errorf("list database migrations: %w", err)
	}
	if len(entries) == 0 {
		return errors.New("missing initial database migration")
	}
	for i, entry := range entries {
		name := entry.Name()
		prefix := fmt.Sprintf("%04d_", i+1)
		if entry.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".sql") || len(name) <= len(prefix)+4 {
			return fmt.Errorf("invalid migration %q, expected %s<name>.sql", name, prefix)
		}
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	version, err := migrationVersion(ctx, tx)
	if err != nil {
		return err
	}
	if version > len(entries) {
		return fmt.Errorf("database schema version %d is newer than this binary (version %d)", version, len(entries))
	}
	if version == len(entries) {
		return nil
	}
	if mode == requireCurrent {
		return errUpgradeRequired
	}
	if version == 0 {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE schema_migrations(
			version INTEGER PRIMARY KEY CHECK(version>0), applied_at TEXT NOT NULL
		) STRICT`); err != nil {
			return err
		}
	}
	for i := version; i < len(entries); i++ {
		name := entries[i].Name()
		// The refactored NDSE format already contains the entire initial
		// schema. Only a newly reserved file needs its CREATE statements.
		if i != 0 || mode == createNew {
			body, err := fs.ReadFile(files, "migrations/"+name)
			if err != nil {
				return fmt.Errorf("read migration %s: %w", name, err)
			}
			if len(strings.TrimSpace(string(body))) == 0 {
				return fmt.Errorf("empty migration %s", name)
			}
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("apply migration %s: %w", name, err)
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)", i+1, storeTimestamp(time.Now())); err != nil {
			return fmt.Errorf("record migration %s: %w", name, err)
		}
	}
	return tx.Commit()
}

// Only a database without the history table can be initialized. An empty or
// discontinuous history is damage, not permission to replay schema changes.
func migrationVersion(ctx context.Context, tx *sql.Tx) (int, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='schema_migrations')").Scan(&exists); err != nil || !exists {
		return 0, err
	}
	var count, first, last int
	if err := tx.QueryRowContext(ctx, "SELECT count(*),coalesce(min(version),0),coalesce(max(version),0) FROM schema_migrations").Scan(&count, &first, &last); err != nil {
		return 0, err
	}
	if first != 1 || last != count {
		return 0, errors.New("database migration history is empty or not contiguous")
	}
	return last, nil
}
