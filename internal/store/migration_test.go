// File purpose: Verifies encrypted SQLite upgrades from released schemas.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/ncruces/go-sqlite3"
)

// legacyDatabase installs only the specified released migrations.
func legacyDatabase(t *testing.T, version int) (string, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "controller.db")
	if err := createEmptyFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := openDatabase(t.Context(), path, databaseVFS, testKey, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	files := []string{"0001_initial.sql", "0002_screen_border.sql"}
	for i, name := range files[:version] {
		schema, err := migrationFiles.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(schema)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO schema_migrations VALUES(?,'2026-11-01T00:00:00Z')`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	return path, db
}

func TestOrderedTimestampConstraints(t *testing.T) {
	s := openTestStore(t)
	putTestAgent(t, s, "tv")
	now := time.Now()
	if _, _, err := s.CreateAccount(t.Context(), AccountInput{Name: "user", AllAgents: true, Roles: []string{"viewer"}}, false, now); err != nil {
		t.Fatal(err)
	}
	cmd := instruction.NewCommand(instruction.DisplayVolumeCommand{Level: 42})
	if _, err := s.CreateCommand(t.Context(), "event", "test", []string{"tv"}, cmd, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ update, invalid string }{
		{`UPDATE command_events SET created_at=?`, "2025-02-29T00:00:00.000000000Z"},
		{`UPDATE pending_deliveries SET created_at=?`, "2024-02-29T00:00:00.1Z"},
		{`UPDATE pending_deliveries SET expires_at=?`, "2024-02-29T00:00:00.-00000001Z"},
		{`UPDATE service_accounts SET last_used_at=?`, "2024-02-29T00:00:00.123456789Z\x00suffix"},
	} {
		if _, err := s.db.Exec(tc.update, "2024-02-29T23:59:59.999999999Z"); err != nil {
			t.Fatalf("%s rejected a valid leap-day instant: %v", tc.update, err)
		}
		if _, err := s.db.Exec(tc.update, tc.invalid); !errors.Is(err, sqlite3.CONSTRAINT_CHECK) {
			t.Fatalf("%s accepted %q or returned the wrong error: %v", tc.update, tc.invalid, err)
		}
	}
}

func TestTimestampMigration(t *testing.T) {
	path, legacy := legacyDatabase(t, 2)
	// Use the released representation directly so the current writer cannot mask an upgrade bug.
	_, err := legacy.Exec(`
		CREATE TEMP VIEW clock AS SELECT '2026-11-01T00:00:00Z' whole,
			'2026-11-01T00:00:00.1Z' tenth, '2026-10-31T22:00:00.000000001-02:00' precise;
		INSERT INTO agent_credentials SELECT 'tv',hex(zeroblob(32)),whole,tenth FROM clock;
		INSERT INTO desired_states(agent_id,generation,revision,content_mode,updated_at)
			SELECT 'tv',hex(zeroblob(16)),1,'default',precise FROM clock;
		INSERT INTO service_accounts(id,name,token_id,token_hash,created_at,updated_at,expires_at,last_used_at)
			SELECT 'user','user','id',zeroblob(32),whole,tenth,'2499-12-31T23:00:00-01:00',tenth FROM clock;
		INSERT INTO service_accounts(id,name,token_id,token_hash,created_at,updated_at)
			SELECT 'other','other','other',zeroblob(32),whole,tenth FROM clock;
		INSERT INTO schedules(id,agent_id,days,power_on,power_off,reminder_enabled,last_on_occurrence)
			VALUES('schedule','tv','["sunday"]','08:00','18:00',0,'2026-11-01T08:00-on');
		INSERT INTO agent_status(agent_id,protocol,hostname,version,status,started_at,uptime_seconds,cec_checked_at,reported_at,last_seen)
			SELECT 'tv',1,'tv.local','1.0.2','online',precise,1,tenth,precise,precise FROM clock;
		INSERT INTO command_events SELECT 'event','test',whole,tenth FROM clock;
		INSERT INTO event_targets(event_id,agent_id) VALUES('event','tv');
		INSERT INTO command_receipts(event_id,agent_id,status,operation,reported_at)
			SELECT 'event','tv','received','restart',precise FROM clock;
		INSERT INTO pending_deliveries SELECT 'event','tv','restart','{"type":"restart"}','broken',whole FROM clock;`)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	if opened, err := Open(ctx, path, testKey); err == nil {
		_ = opened.Close()
		t.Fatal("upgraded a database with a malformed timestamp")
	}
	repair, err := openDatabase(ctx, path, databaseVFS, testKey, false)
	if err != nil {
		t.Fatal(err)
	}
	defer repair.Close()
	var rolledBack bool
	if err := repair.QueryRow(`SELECT max(version)=2 AND
		(SELECT created_at='2026-11-01T00:00:00Z' FROM agent_credentials) AND
		(SELECT expires_at='broken' FROM pending_deliveries) FROM schema_migrations`).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatalf("upgrade rolled back=%t, error=%v", rolledBack, err)
	}
	if _, err := repair.Exec(`UPDATE pending_deliveries SET expires_at='2026-11-01T00:00:00.1Z'`); err != nil {
		t.Fatal(err)
	}
	if err := repair.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 { // Initial upgrade and subsequent reopen must agree.
		upgraded, err := Open(ctx, path, testKey)
		if err != nil {
			t.Fatal(err)
		}
		const expected = `WITH clock(whole,tenth,precise) AS (VALUES
			('2026-11-01T00:00:00.000000000Z','2026-11-01T00:00:00.100000000Z','2026-11-01T00:00:00.000000001Z')) `
		for _, query := range []string{
			`SELECT max(version)=3 AND count(*) FILTER (WHERE version<=2 AND applied_at=whole)=2 FROM schema_migrations,clock`,
			`SELECT created_at=whole AND updated_at=tenth FROM agent_credentials,clock`,
			`SELECT updated_at=precise FROM desired_states,clock`,
			`SELECT created_at=whole AND updated_at=tenth AND expires_at='2500-01-01T00:00:00.000000000Z' AND last_used_at=tenth FROM service_accounts,clock WHERE id='user'`,
			`SELECT expires_at IS NULL AND last_used_at IS NULL FROM service_accounts WHERE id='other'`,
			`SELECT created_at=whole AND updated_at=tenth FROM command_events,clock`,
			`SELECT created_at=whole AND expires_at=tenth FROM pending_deliveries,clock`,
			`SELECT reported_at=precise FROM command_receipts,clock`,
			`SELECT last_seen=precise AND started_at='2026-10-31T22:00:00.000000001-02:00' AND reported_at=started_at AND cec_checked_at='2026-11-01T00:00:00.1Z' FROM agent_status,clock`,
			`SELECT last_on_occurrence='2026-11-01T08:00-on' FROM schedules`,
			`SELECT NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)`,
		} {
			var ok bool
			if err := upgraded.db.QueryRow(expected + query).Scan(&ok); err != nil || !ok {
				_ = upgraded.Close()
				t.Fatalf("%s: result=%t, error=%v", query, ok, err)
			}
		}
		if err := upgraded.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLegacyAgentSecretsRequireFreshInstallation protects existing controller authority.
func TestLegacyAgentSecretsRequireFreshInstallation(t *testing.T) {
	path, db := legacyDatabase(t, 0)
	if _, err := db.Exec(`INSERT INTO schema_migrations VALUES(1,'2026-11-01T00:00:00Z'),(2,'2026-11-01T00:00:00Z'),(3,'2026-11-01T00:00:00Z');
 CREATE TABLE agent_credentials(agent_id TEXT PRIMARY KEY,psk TEXT NOT NULL,tunnel_address TEXT NOT NULL);
 INSERT INTO agent_credentials VALUES('display','legacy-test-value','10.0.0.2')`); err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(t.Context(), path, testKey); err == nil {
		opened.Close()
		t.Fatal("opened a legacy authority database")
	} else if !strings.Contains(err.Error(), "fresh installation") {
		t.Fatal(err)
	}
	var value string
	if err := db.QueryRow("SELECT psk FROM agent_credentials WHERE agent_id='display'").Scan(&value); err != nil || value != "legacy-test-value" {
		t.Fatalf("legacy authority changed: %v", err)
	}
}
