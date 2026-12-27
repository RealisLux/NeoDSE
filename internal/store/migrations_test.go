// File purpose: Exercises fresh installation, atomic upgrades and schema refusal.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestRefactoredBaseline(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "controller.db")
	// Simulate the refactored build that installed this schema directly.
	schema, err := migrationFiles.ReadFile("migrations/0001_initial.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(schema)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO tenants VALUES(?, 'keep', '', 'created', 'updated')", testTenant); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO display_settings(tenant_id,overrides,version)
		VALUES(?, '{"clock":false,"fullscreen_clock":true,"fullscreen_clock_duration":15,"border_width":12}', 'old')`, testTenant); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	wantUID, wantGID := serviceOwner(t, path)
	if maintenance, err := OpenForMaintenance(ctx, path, nil, true); !errors.Is(err, errUpgradeRequired) {
		_ = maintenance.Close()
		t.Fatalf("maintenance attempted to initialize history: %v", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if uid, gid := fileOwner(t, path+suffix); uid != wantUID || gid != wantGID {
			t.Fatalf("maintenance left %s owned by %d:%d", suffix, uid, gid)
		}
	}
	upgraded, err := OpenPlaintext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	var name string
	if err := upgraded.db.QueryRow("SELECT name FROM tenants WHERE id=?", testTenant).Scan(&name); err != nil || name != "keep" {
		t.Fatalf("lost existing tenant: %q, %v", name, err)
	}
	cfg, err := upgraded.Settings(ctx, testTenant, "")
	if err != nil || len(cfg.Overrides) != 2 || cfg.Values.Clock || cfg.Values.Width != 12 {
		t.Fatalf("unexpected settings after retiring the display clock schedule: %+v, %v", cfg, err)
	}
	current, err := OpenForMaintenance(ctx, path, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
}

// TestPendingMigrations simulates a future build without shipping any test DDL.
func TestPendingMigrations(t *testing.T) {
	for _, filesystem := range []string{plaintextVFS, databaseVFS} {
		t.Run(filesystem, func(t *testing.T) {
			ctx := t.Context()
			path := filepath.Join(t.TempDir(), "controller.db")
			var key []byte
			if filesystem == databaseVFS {
				key = testKey
			}
			db, err := open(ctx, path, filesystem, key, createNew)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.CreateTenant(ctx, testTenant, "before", "", time.Now()); err != nil {
				t.Fatal(err)
			}
			files := fstest.MapFS{}
			entries, err := migrationFiles.ReadDir("migrations")
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				// A current database must never execute any of these again.
				files["migrations/"+entry.Name()] = &fstest.MapFile{Data: []byte("DO NOT REPLAY")}
			}
			base := len(entries)
			check := func(version int, want string) {
				t.Helper()
				var count int
				var name string
				if err := db.db.QueryRow("SELECT count(*) FROM schema_migrations WHERE applied_at<>''").Scan(&count); err != nil || count != version {
					t.Fatalf("history length=%d, want %d: %v", count, version, err)
				}
				if err := db.db.QueryRow("SELECT name FROM tenants WHERE id=?", testTenant).Scan(&name); err != nil || name != want {
					t.Fatalf("tenant name=%q, want %q: %v", name, want, err)
				}
			}
			check(base, "before")
			files[fmt.Sprintf("migrations/%04d_add.sql", base+1)] = &fstest.MapFile{Data: []byte("ALTER TABLE tenants ADD COLUMN label TEXT; UPDATE tenants SET name='after'")}
			last := fmt.Sprintf("migrations/%04d_fill.sql", base+2)
			files[last] = &fstest.MapFile{Data: []byte("UPDATE tenants SET label=name; INSERT INTO absent VALUES(1)")}
			if err := migrate(ctx, db.db, requireCurrent, files); !errors.Is(err, errUpgradeRequired) {
				t.Fatalf("maintenance with pending changes: %v", err)
			}
			if err := migrate(ctx, db.db, upgrade, files); err == nil || !strings.Contains(err.Error(), "fill.sql") {
				t.Fatalf("failed upgrade: %v", err)
			}
			check(base, "before")
			files[last].Data = []byte("UPDATE tenants SET label=name")
			for range 2 {
				if err := migrate(ctx, db.db, upgrade, files); err != nil {
					t.Fatal(err)
				}
				check(base+2, "after")
			}
			var label string
			if err := db.db.QueryRow("SELECT label FROM tenants").Scan(&label); err != nil || label != "after" {
				t.Fatalf("ordered backfill: %q, %v", label, err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if older, err := open(ctx, path, filesystem, key, upgrade); err == nil || !strings.Contains(err.Error(), "newer than this binary") {
				_ = older.Close()
				t.Fatalf("older build accepted upgraded database: %v", err)
			}
		})
	}
}

func TestInvalidMigrationHistory(t *testing.T) {
	for name, change := range map[string]string{
		"empty": "DELETE FROM schema_migrations",
		"gap":   "UPDATE schema_migrations SET version=version+2 WHERE version=(SELECT max(version) FROM schema_migrations)",
	} {
		t.Run(name, func(t *testing.T) {
			db := openTestStore(t)
			if _, err := db.db.Exec(change); err != nil {
				t.Fatal(err)
			}
			if err := migrate(t.Context(), db.db, upgrade, migrationFiles); err == nil || !strings.Contains(err.Error(), "not contiguous") {
				t.Fatalf("damaged migration history: %v", err)
			}
		})
	}
}

func TestInvalidMigrationFiles(t *testing.T) {
	db := openTestStore(t)
	for _, name := range []string{"0001_duplicate.sql", "0003_gap.sql", "2_unpadded.sql", "0002_.sql", "invalid.sql"} {
		files := fstest.MapFS{"migrations/0001_initial.sql": {}, "migrations/" + name: {}}
		if err := migrate(t.Context(), db.db, upgrade, files); err == nil || !strings.Contains(err.Error(), "invalid migration") {
			t.Errorf("invalid name %s: %v", name, err)
		}
	}
}
