// File purpose: Verifies database creation, agent lifecycle, durable restoration, and test-store setup.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/protocol"
)

// TestStoppedDatabaseBackupRestoresAuthority verifies a copied backup on a distinct path.
func TestStoppedDatabaseBackupRestoresAuthority(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "controller.db")
	database, err := Create(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	now := time.Now().UTC()
	fingerprint := strings.Repeat("ab", 32)
	if err := enrollTestKey(ctx, database, "display", fingerprint, false, now); err != nil {
		t.Fatal(err)
	}
	account, token, err := database.CreateAccount(ctx, AccountInput{Name: "viewer"}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	content := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://display.example/"}}
	if err := database.ReplaceMembership(ctx, testTenant, account.ID, []string{"viewer"}, MembershipAccess{Admin: true, Operators: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.UpdateDesiredStates(ctx, testTenant, "content", "test", []string{"display"}, DesiredChange{Content: &content}, now); err != nil {
		t.Fatal(err)
	}
	if err := database.SetSchedule(ctx, testTenant, Scope{}, "display", &Schedule{Days: []string{"monday"}, PowerOn: "08:00", PowerOff: "18:00", Enabled: true}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateCommand(ctx, testTenant, "hardware", "test", []string{"display"}, instruction.NewCommand(instruction.RebootCommand{}), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if claimed, err := database.ClaimDelivery(ctx, testTenant, "hardware", "display", now); err != nil || !claimed {
		t.Fatalf("claim: %t %v", claimed, err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	restoredPath := filepath.Join(t.TempDir(), "restored.db")
	if err := os.WriteFile(restoredPath, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(ctx, restoredPath, testKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	auth, err := restored.AuthenticateAccount(ctx, strings.Split(token, "_")[1], token, now)
	if err != nil || auth.AccountID != account.ID || auth.ControllerAdmin {
		t.Fatalf("restored scope differs: %#v %v", auth, err)
	}
	if roles, err := restored.TenantRoles(ctx, auth, testTenant); err != nil || len(roles) != 1 || roles[0] != "viewer" {
		t.Fatalf("missing restored grant %v %v", roles, err)
	}
	if got, err := restored.AgentKey(ctx, "display"); err != nil || got != fingerprint {
		t.Fatal("agent credential was not restored")
	}
	state, err := restored.DesiredState(ctx, testTenant, "display")
	if err != nil || state.State.Content.Mode != content.Mode || len(state.State.Content.URLs) != 1 || state.State.Content.URLs[0] != content.URLs[0] {
		t.Fatalf("desired content was not restored: %#v %v", state, err)
	}
	if allowed, err := restored.ProxyAllowed(ctx, testTenant, "display", "https://display.example:443"); err != nil || !allowed {
		t.Fatal("proxy policy was not restored")
	}
	if jobs, err := restored.EnabledSchedules(ctx); err != nil || len(jobs) != 1 || jobs[0].AgentID != "display" {
		t.Fatalf("schedule was not restored: %#v %v", jobs, err)
	}
	if err := restored.RecoverDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	if queued, err := restored.ClaimDelivery(ctx, testTenant, "hardware", "display", now); err != nil || queued {
		t.Fatalf("restore reopened an attempted hardware action: %#v %v", queued, err)
	}
	event, err := restored.Event(ctx, testTenant, "hardware")
	if err != nil || len(event.Deliveries) != 1 || event.Deliveries[0].Status != "uncertain" {
		t.Fatalf("restore lost uncertainty: %#v %v", event, err)
	}
}

// TestAgentStateSurvivesDatabaseReopen verifies agent state survives database reopen.
func TestAgentStateSurvivesDatabaseReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "controller.db")
	store, err := Create(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	if err := enrollTestKey(ctx, store, "display-01", strings.Repeat("ab", 32), false, now); err != nil {
		t.Fatal(err)
	}
	initial, err := store.DesiredState(ctx, testTenant, "display-01")
	if err != nil {
		t.Fatal(err)
	}
	if initial.State.Content.Mode != instruction.ContentDefault || len(initial.State.Content.URLs) != 0 || len(initial.State.Content.ProxyAllow) != 0 {
		t.Fatalf("unsafe initial state: %#v", initial.State)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	restored, err := reopened.DesiredState(ctx, testTenant, "display-01")
	if err != nil {
		t.Fatal(err)
	}
	if restored.Generation != initial.Generation || restored.Revision != initial.Revision || restored.State.Content.Mode != initial.State.Content.Mode {
		t.Fatalf("restored state = %#v, want %#v", restored, initial)
	}
}

// TestOpenRefusesUnrecognizedDatabase checks both format markers before SQLite
// switches a foreign database from its original journal mode to WAL.
func TestOpenRefusesUnrecognizedDatabase(t *testing.T) {
	for _, tc := range []struct {
		name        string
		id, version int
	}{
		{"unmarked", 0, 0},
		{"unrelated", 1234, databaseFormatVersion},
		{"previous", 0x4e445347, 0},
		{"unversioned", databaseApplicationID, 0},
		{"prior-version", databaseApplicationID, databaseFormatVersion - 1},
		{"unknown-version", databaseApplicationID, databaseFormatVersion + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "unrelated.db")
			db, err := sql.Open("sqlite3", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=%d", tc.id, tc.version)); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("CREATE TABLE unrelated(value TEXT); INSERT INTO unrelated VALUES ('existing data')"); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			before := fileDigest(t, path)
			if opened, err := OpenPlaintext(t.Context(), path); err == nil {
				_ = opened.Close()
				t.Fatal("unrecognized database was opened")
			} else if !errors.Is(err, errUnsupportedFormat) {
				t.Fatal(err)
			}
			if fileDigest(t, path) != before {
				t.Fatal("opening an unrecognized database modified it")
			}
		})
	}
}

// TestOpenWithPendingWAL copies an idle database before its last connection
// closes, simulating the uncheckpointed writes left by a crash.
func TestOpenWithPendingWAL(t *testing.T) {
	for _, tc := range []struct {
		name, change string
	}{
		{"current", ""},
		{"foreign-header", "PRAGMA application_id=1234; PRAGMA wal_checkpoint(TRUNCATE)"},
		{"foreign-wal", "PRAGMA user_version=0"},
		{"newer-wal", "INSERT INTO schema_migrations SELECT max(version)+1,'future' FROM schema_migrations"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := filepath.Join(t.TempDir(), "source.db")
			db, err := Create(t.Context(), source, testKey)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if tc.change != "" {
				if _, err := db.db.Exec(tc.change); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.CreateTenant(t.Context(), testTenant, "pending", "", time.Now()); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "controller.db")
			for _, suffix := range []string{"", "-wal", "-shm"} {
				data, err := os.ReadFile(source + suffix)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path+suffix, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			opened, err := Open(t.Context(), path, testKey)
			if tc.change == "" {
				if err != nil {
					t.Fatal(err)
				}
				defer opened.Close()
				if err := opened.CreateTenant(t.Context(), testTenant, "duplicate", "", time.Now()); !errors.Is(err, ErrConflict) {
					t.Fatalf("missing committed tenant from WAL: %v", err)
				}
				return
			}
			rejected := errors.Is(err, errUnsupportedFormat)
			if tc.name == "newer-wal" {
				rejected = err != nil && strings.Contains(err.Error(), "newer than this binary")
			}
			if !rejected {
				_ = opened.Close()
				t.Fatalf("unexpected open result: %v", err)
			}
			// SQLite rebuilds the disposable SHM index to read an existing WAL.
			// A foreign main header must be rejected before even this step.
			for _, suffix := range []string{"", "-wal", "-shm"} {
				if suffix == "-shm" && tc.name != "foreign-header" {
					continue
				}
				if fileDigest(t, path+suffix) != fileDigest(t, source+suffix) {
					t.Errorf("opening an unrecognized database modified %s", path+suffix)
				}
			}
		})
	}
}

// TestAgentQueriesAndStatusProjection verifies agent queries and status projection.
func TestAgentQueriesAndStatusProjection(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-b")
	putTestAgent(t, store, "display-a")
	ctx := context.Background()
	if err := store.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	exists, err := store.AgentExists(ctx, testTenant, "display-a")
	if err != nil || !exists {
		t.Fatalf("AgentExists()=%t error=%v", exists, err)
	}
	fingerprint, err := store.AgentKey(ctx, "display-a")
	if err != nil || len(fingerprint) != 64 {
		t.Fatalf("AgentKey() length=%d error=%v", len(fingerprint), err)
	}
	now := time.Now().UTC()
	report := protocol.Status{Protocol: protocol.Version, AgentID: "display-a", Hostname: "screen.local", Version: "1.0.0", Status: "online", StartedAt: now.Add(-time.Hour).Format(time.RFC3339), UptimeSeconds: 3600, CECEnabled: true, CECPower: "on", CECOutput: "power status: on", CECCheckedAt: now.Format(time.RFC3339Nano), Timestamp: now.Format(time.RFC3339Nano)}
	if err := store.SaveStatus(ctx, testTenant, report, now); err != nil {
		t.Fatal(err)
	}
	statuses, err := store.AgentStatuses(ctx, testTenant)
	if err != nil || len(statuses) != 2 || statuses[0].AgentID != "display-a" || statuses[1].AgentID != "display-b" ||
		statuses[0].Hostname != "screen.local" || statuses[0].Status != "offline" {
		t.Fatalf("AgentStatuses()=%#v error=%v", statuses, err)
	}
	for _, want := range statuses {
		if got, err := store.AgentStatus(ctx, testTenant, want.AgentID); err != nil || got != want {
			t.Fatalf("agent status %s = %#v, want %#v, error %v", want.AgentID, got, want, err)
		}
	}
	if _, err := store.AgentStatus(ctx, testTenant, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing agent status error = %v", err)
	}
	cec, err := store.CECStatus(ctx, testTenant, "display-a")
	if err != nil || !cec.CECEnabled || cec.CECPower != "on" || cec.CECOutput != "power status: on" || cec.CECCheckedAt != now.Format(time.RFC3339Nano) {
		t.Fatalf("CECStatus()=%#v error=%v", cec, err)
	}
	if _, err := store.db.Exec(`UPDATE agent_status SET last_seen='' WHERE agent_id='display-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AgentStatus(ctx, testTenant, "display-a"); err == nil {
		t.Fatal("accepted an empty timestamp on a stored agent report")
	}
}

// TestAgentLifecycleReturnsTypedErrors verifies agent lifecycle returns typed errors.
func TestAgentLifecycleReturnsTypedErrors(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	putTestAgent(t, store, "display-01")
	if err := enrollTestKey(ctx, store, "display-01", strings.Repeat("cd", 32), false, time.Now()); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate agent error = %v, want conflict", err)
	}
	if err := enrollTestKey(ctx, store, "display-01", strings.Repeat("cd", 32), true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if fingerprint, err := store.AgentKey(ctx, "display-01"); err != nil || fingerprint != strings.Repeat("cd", 32) {
		t.Fatalf("rotated agent fingerprint=%q error=%v", fingerprint, err)
	}
	if err := enrollTestKey(ctx, store, "display-02", strings.Repeat("cd", 32), false, time.Now()); err == nil {
		t.Fatal("duplicate public key was enrolled")
	}
	if _, err := store.AgentKey(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing agent fingerprint error = %v, want not found", err)
	}
	if err := store.RemoveAgent(ctx, testTenant, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing agent error = %v, want not found", err)
	}
	if err := store.RemoveAgent(ctx, testTenant, "display-01"); err != nil {
		t.Fatal(err)
	}
	if exists, err := store.AgentExists(ctx, testTenant, "display-01"); err != nil || exists {
		t.Fatalf("removed agent exists=%t error=%v", exists, err)
	}
	if _, err := store.DesiredState(ctx, testTenant, "display-01"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cascaded desired state error = %v, want not found", err)
	}
}

// TestReplacementConnectionsRetainSQLiteSecurityPragmas verifies replacement
// connections preserve confinement and can reprepare authenticated operations.
func TestReplacementConnectionsRetainSQLiteSecurityPragmas(t *testing.T) {
	db := openTestStore(t)
	db.db.SetMaxIdleConns(0)
	for _, check := range []struct {
		query string
		want  int
	}{{"PRAGMA foreign_keys", 1}, {"PRAGMA trusted_schema", 0}, {"PRAGMA synchronous", 2}, {"PRAGMA busy_timeout", 5000}} {
		var got int
		if err := db.db.QueryRow(check.query).Scan(&got); err != nil || got != check.want {
			t.Fatalf("%s = %d, error %v", check.query, got, err)
		}
	}
	if _, err := db.db.Exec(`INSERT INTO event_targets(event_id,agent_id) VALUES('missing','missing')`); err == nil {
		t.Fatal("replacement connection disabled foreign keys")
	}
	putTestAgent(t, db, "display-01")
	ctx := context.Background()
	for _, key := range []string{strings.Repeat("ab", 32), strings.Repeat("cd", 32)} {
		if err := enrollTestKey(ctx, db, "display-01", key, true, time.Now()); err != nil {
			t.Fatal(err)
		}
		if actual, err := db.AgentKey(ctx, "display-01"); err != nil || actual != key {
			t.Fatalf("prepared credential lookup on replacement connection failed: %v", err)
		}
	}
	now := time.Now()
	if _, err := db.CreateCommand(ctx, testTenant, "replacement", "test", []string{"display-01"}, instruction.NewCommand(instruction.RestartCommand{}), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if claimed, err := db.ClaimDelivery(ctx, testTenant, "replacement", "display-01", now); err != nil || !claimed {
		t.Fatalf("prepared delivery claim on replacement connection: claimed=%v error=%v", claimed, err)
	}
	if _, err := db.SaveReceipt(ctx, testTenant, "replacement", Receipt{AgentID: "display-01", Status: "completed", Operation: "restart", Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	event, err := db.Event(ctx, testTenant, "replacement")
	if err != nil || len(event.Deliveries) != 1 || event.Deliveries[0].Status != "completed" {
		t.Fatalf("prepared receipt on replacement connection: event=%+v error=%v", event, err)
	}
}

// TestOpenRejectsDirectoryPath verifies open rejects directory path.
func TestOpenRejectsDirectoryPath(t *testing.T) {
	if store, err := Open(context.Background(), t.TempDir(), testKey); err == nil {
		_ = store.Close()
		t.Fatal("directory path was accepted as a database")
	}
}

// TestStoreNilCloseAndClosedPing verifies store nil close and closed ping.
func TestStoreNilCloseAndClosedPing(t *testing.T) {
	var absent *Store
	if err := absent.Close(); err != nil {
		t.Fatal(err)
	}
	store := openTestStore(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Ping(context.Background()); err == nil {
		t.Fatal("closed database reported ready")
	}
}

// TestClosedStoreReturnsUnavailable verifies closed store returns unavailable.
func TestClosedStoreReturnsUnavailable(t *testing.T) {
	store := openTestStore(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.Ping(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("closed store ping error = %v, want unavailable", err)
	}
	if _, err := store.AgentKey(context.Background(), "display-01"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("closed store query error = %v, want unavailable", err)
	}
	if _, err := store.AgentExists(context.Background(), testTenant, "display-01"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("closed store existence error = %v, want unavailable", err)
	}
}

// testKey is the fixed database key shared by store tests.
var testKey = bytes.Repeat([]byte{0x42}, KeySize)

const testTenant = "11111111111111111111111111111111"

// openTestStore creates an isolated database and registers cleanup.
func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Create(context.Background(), filepath.Join(t.TempDir(), "controller.db"), testKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// putTestAgent provisions one deterministic agent for dependent store tests.
func putTestAgent(t *testing.T, store *Store, agentID string) {
	t.Helper()
	if err := enrollTestKey(context.Background(), store, agentID, fmt.Sprintf("%x", sha256.Sum256([]byte(agentID))), false, time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
}

// TestPairingLifecycle covers short-lived, key-bound and single-use approval.
func TestPairingLifecycle(t *testing.T) {
	db := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	if err := db.CreateTenant(ctx, testTenant, "Test", "", now); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("cd", 32)
	req := Pairing{Hostname: "screen", Version: "v1"}
	code, p, err := db.RequestPairing(ctx, key, req, now)
	if err != nil || len(code) != 8 {
		t.Fatal(err)
	}
	if got, poll, err := db.RequestPairing(ctx, key, req, now.Add(time.Minute)); err != nil || got != code || poll != p {
		t.Fatal("poll changed pairing", err)
	}
	if got, err := db.PreviewPairing(ctx, code, now); err != nil || got != p {
		t.Fatal(err)
	}
	a := Approval{TenantID: testTenant, AgentID: "display", Code: code, RequestID: p.RequestID, FriendlyName: "Desk"}
	if err := db.ApprovePairing(ctx, a, now.Add(PairingLifetime)); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	now = now.Add(PairingLifetime)
	next, p2, err := db.RequestPairing(ctx, key, req, now)
	if err != nil || p2.RequestID == p.RequestID {
		t.Fatal("expired request was reused", err)
	}
	a.Code = next
	if err := db.ApprovePairing(ctx, a, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("accepted stale review", err)
	}
	a.RequestID = p2.RequestID
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- db.ApprovePairing(ctx, a, now) }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrNotFound) {
		t.Fatalf("concurrent approvals %v %v", first, second)
	}
	if id, name, err := db.Enrollment(ctx, key); err != nil || id != "display" || name != "Desk" {
		t.Fatal(id, name, err)
	}
	if _, err := db.PreviewPairing(ctx, next, now); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestPairingCapacity(t *testing.T) {
	db := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	req := Pairing{Hostname: "display", Version: "1"}
	var first string
	for i := range maxPendingPairings {
		code, _, err := db.RequestPairing(ctx, fmt.Sprintf("%064x", i), req, now)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = code
		}
	}
	overflow := strings.Repeat("f", 64)
	if _, _, err := db.RequestPairing(ctx, overflow, req, now); !errors.Is(err, ErrConflict) {
		t.Fatal("pending limit", err)
	}
	key := strings.Repeat("0", 64)
	if code, _, err := db.RequestPairing(ctx, key, req, now); err != nil || code != first {
		t.Fatal("capacity broke polling", err)
	}
	req.Hostname = "new-hostname"
	if _, _, err := db.RequestPairing(ctx, key, req, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PreviewPairing(ctx, first, now); !errors.Is(err, ErrNotFound) {
		t.Fatal("metadata change kept old review", err)
	}
	if _, _, err := db.RequestPairing(ctx, overflow, req, now.Add(PairingLifetime)); err != nil {
		t.Fatal("expired requests still using capacity", err)
	}
}

func enrollTestKey(ctx context.Context, db *Store, id, fingerprint string, replace bool, now time.Time) error {
	if err := db.CreateTenant(ctx, testTenant, "Fixture", "", now); err != nil && !errors.Is(err, ErrConflict) {
		return err
	}
	return pairTestDevice(ctx, db, testTenant, id, fingerprint, replace, now)
}

func pairTestDevice(ctx context.Context, db *Store, tenant, id, fingerprint string, replace bool, now time.Time) error {
	code, request, err := db.RequestPairing(ctx, fingerprint, Pairing{Hostname: "test", Version: "test"}, now)
	if err != nil {
		return err
	}
	return db.ApprovePairing(ctx, Approval{TenantID: tenant, AgentID: id, Code: code, RequestID: request.RequestID, Replace: replace}, now)
}
