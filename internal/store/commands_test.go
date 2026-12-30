// File purpose: Verifies transient command dispatch, durable delivery outcomes, receipts, and transactional rollback.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/protocol"
)

func TestTransientPayloadNeverReachesDisk(t *testing.T) {
	ctx, now := t.Context(), time.Now()
	path := filepath.Join(t.TempDir(), "controller.db")
	db, err := CreatePlaintext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	putTestAgent(t, db, "display")
	const secret = "private banner text that must stay in memory"
	command := instruction.NewCommand(instruction.BannerCommand{Message: secret, Severity: "info", DurationSeconds: 30})
	records, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, command, now, now.Add(time.Minute))
	if err != nil || len(records) != 1 || records[0].Command != command {
		t.Fatalf("in-memory records=%v err=%v", records, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte("banner")) || bytes.Contains(data, []byte(secret)) {
		t.Fatalf("expected only operation metadata on disk, error=%v", err)
	}
}

func TestReceiptBindsOperationAndAllowsOnlyForwardTransitions(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "display")
	ctx, now := t.Context(), time.Now().UTC()
	command := instruction.NewCommand(instruction.ReloadCommand{})
	if _, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, command, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reported := now.Add(time.Minute)
	save := func(operation, status string, want bool, wantErr error) {
		t.Helper()
		receipt := Receipt{AgentID: "display", Status: status, Operation: operation, Timestamp: reported}
		got, err := db.SaveReceipt(ctx, testTenant, "event", receipt)
		if got != want || !errors.Is(err, wantErr) {
			t.Fatalf("%s/%s recorded=%t error=%v", operation, status, got, err)
		}
	}
	save("reload", "completed", false, ErrInvalidState)
	if ok, err := db.ClaimDelivery(ctx, testTenant, "event", "display", now); err != nil || !ok {
		t.Fatalf("claim=%t error=%v", ok, err)
	}
	save("restart", "completed", false, ErrInvalidState)
	save("desired_state", "accepted", false, ErrInvalidState)
	save("reload", "accepted", false, ErrInvalidState)
	if state, err := db.Event(ctx, testTenant, "event"); err != nil || len(state.Receipts) != 0 || !state.UpdatedAt.Equal(now) || state.Deliveries[0].Status != "uncertain" {
		t.Fatalf("invalid receipt changed outcome: %+v err=%v", state, err)
	}
	save("reload", "received", true, nil)
	save("reload", "received", false, nil)
	save("reload", "completed", true, nil)
	event, err := db.Event(ctx, testTenant, "event")
	if err != nil || len(event.Receipts) != 2 || event.Receipts[1].Operation != "reload" || !event.Receipts[1].Timestamp.Equal(reported) || event.UpdatedAt.After(time.Now()) || event.UpdatedAt.Before(now) {
		t.Fatalf("clock or history incorrect: %+v error=%v", event, err)
	}
	reported = now.Add(-time.Minute)
	for _, status := range []string{"completed", "received", "failed", "expired", "unsupported"} {
		save("reload", status, false, nil)
	}
	after, err := db.Event(ctx, testTenant, "event")
	if err != nil || len(after.Receipts) != 2 || after.Deliveries[0].Status != "completed" || !after.UpdatedAt.Equal(event.UpdatedAt) {
		t.Fatalf("late receipt changed outcome: %+v error=%v", after, err)
	}
}

func TestDisplayReceiptPreservesMeasuredPower(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "display")
	ctx, now := t.Context(), time.Now().UTC()
	status := protocol.Status{AgentID: "display", CECPower: "on", CECOutput: "measured", CECCheckedAt: now.Format(time.RFC3339Nano)}
	if err := db.SaveStatus(ctx, testTenant, status, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		operation      instruction.DisplayOperation
		status, reason string
	}{
		{instruction.DisplayOff, "completed", ""},
		{instruction.DisplayMute, "completed", ""},
		{instruction.DisplayOn, "failed", "x" + strings.Repeat("界", 341)},
	} {
		id := string(tc.operation)
		command := instruction.NewCommand(instruction.DisplayCommand{Operation: tc.operation})
		if _, err := db.CreateCommand(ctx, testTenant, id, "test", []string{"display"}, command, now, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if claimed, err := db.ClaimDelivery(ctx, testTenant, id, "display", now); err != nil || !claimed {
			t.Fatalf("claim=%t error=%v", claimed, err)
		}
		receipt := Receipt{AgentID: "display", Status: tc.status, Operation: "display", Error: tc.reason, Value: "standby", Timestamp: now.Add(time.Second)}
		if _, err := db.SaveReceipt(ctx, testTenant, id, receipt); err != nil {
			t.Fatal(err)
		}
		event, err := db.Event(ctx, testTenant, id)
		if err != nil || len(event.Receipts) != 1 || event.Receipts[0] != receipt || event.Deliveries[0].Status != tc.status {
			t.Fatalf("event=%#v error=%v", event, err)
		}
		got, err := db.CECStatus(ctx, testTenant, "display")
		if err != nil || got.CECPower != status.CECPower || got.CECOutput != status.CECOutput || got.CECCheckedAt != status.CECCheckedAt {
			t.Fatalf("receipt changed measured status=%#v error=%v", got, err)
		}
	}
}

// TestStateEventExistsBeforeAuthenticatedReceipt verifies state event exists before authenticated receipt.
func TestStateEventExistsBeforeAuthenticatedReceipt(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	now := time.Now().UTC()
	if _, err := store.CreateStateEvent(context.Background(), testTenant, "event-reconcile", "reconciliation", "display-01", now); err != nil {
		t.Fatal(err)
	}
	receipt := Receipt{AgentID: "display-01", Status: "accepted", Operation: "desired_state", Timestamp: now.Add(time.Second)}
	if _, err := store.SaveReceipt(context.Background(), testTenant, "event-reconcile", receipt); err != nil {
		t.Fatal(err)
	}
	event, err := store.Event(context.Background(), testTenant, "event-reconcile")
	if err != nil || len(event.Targets) != 1 || len(event.Receipts) != 1 || event.Targets[0] != "display-01" {
		t.Fatalf("state event=%#v error=%v", event, err)
	}
}

// TestAcceptedDesiredStateResolvesEarlierDeliveries keeps the events returned
// to operators meaningful when a display applies changes after reconnecting.
func TestAcceptedDesiredStateResolvesEarlierDeliveries(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx := context.Background()
	now := time.Now().UTC()
	publish := func(eventID, url string) {
		t.Helper()
		content := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{url}}
		if _, err := store.UpdateDesiredStates(ctx, testTenant, eventID, "http-api", []string{"display-01"}, DesiredChange{Content: &content}, now); err != nil {
			t.Fatal(err)
		}
	}
	publish("event-superseded", "https://display.example/first")
	// The display received the first change before its connection dropped.
	if _, err := store.SaveReceipt(ctx, testTenant, "event-superseded", Receipt{AgentID: "display-01", Status: "received", Operation: "desired_state", Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	publish("event-latest", "https://display.example/latest")
	command := instruction.NewCommand(instruction.BannerCommand{Message: "unrelated", Severity: "info", DurationSeconds: 5})
	if _, err := store.CreateCommand(ctx, testTenant, "event-command", "http-api", []string{"display-01"}, command, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateStateEvent(ctx, testTenant, "event-reconcile", "reconciliation", "display-01", now); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"received", "accepted"} {
		receipt := Receipt{AgentID: "display-01", Status: status, Operation: "desired_state", Timestamp: now.Add(time.Second)}
		if _, err := store.SaveReceipt(ctx, testTenant, "event-reconcile", receipt); err != nil {
			t.Fatal(err)
		}
	}
	for eventID, want := range map[string]Delivery{
		"event-reconcile":  {AgentID: "display-01", Status: "accepted"},
		"event-latest":     {AgentID: "display-01", Status: "accepted", Reason: "applied through event event-reconcile"},
		"event-superseded": {AgentID: "display-01", Status: "expired", Reason: "superseded by revision 3"},
		"event-command":    {AgentID: "display-01", Status: "queued"},
	} {
		event, err := store.EventAt(ctx, testTenant, eventID, now)
		if err != nil || len(event.Deliveries) != 1 || event.Deliveries[0] != want {
			t.Errorf("%s deliveries=%#v error=%v, want %#v", eventID, event.Deliveries, err, want)
		}
	}
	latest, err := store.Event(ctx, testTenant, "event-latest")
	if err != nil || latest.UpdatedAt.Before(now) || latest.UpdatedAt.After(time.Now()) {
		t.Fatalf("resolved event update time=%s error=%v", latest.UpdatedAt, err)
	}
}

// TestStateEventValidationAndRollback verifies malformed or unknown targets cannot leave partial events.
func TestStateEventValidationAndRollback(t *testing.T) {
	store := openTestStore(t)
	now := time.Now().UTC()
	if _, err := store.CreateStateEvent(context.Background(), testTenant, "", "reconciliation", "display-01", now); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("invalid state event error = %v", err)
	}
	if _, err := store.CreateStateEvent(context.Background(), testTenant, "event-missing-agent", "reconciliation", "display-01", now); err == nil {
		t.Fatal("unknown state-event target was accepted")
	}
	if _, err := store.Event(context.Background(), testTenant, "event-missing-agent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partial state event error = %v", err)
	}
}

// TestCreateCommandRollsBackOnInvalidTarget verifies create command rolls back on invalid target.
func TestCreateCommandRollsBackOnInvalidTarget(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	now := time.Now().UTC()
	_, err := store.CreateCommand(context.Background(), testTenant, "event-rollback", "test", []string{"display-01", "missing"}, instruction.NewCommand(instruction.RestartCommand{}), now, now.Add(time.Minute))
	if err == nil {
		t.Fatal("invalid target was accepted")
	}
	if _, eventErr := store.Event(context.Background(), testTenant, "event-rollback"); !errors.Is(eventErr, ErrNotFound) {
		t.Fatalf("rolled-back command event error = %v, want not found", eventErr)
	}
}

func TestLegacyVolumeCannotBeQueued(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	var command instruction.Command
	if err := json.Unmarshal([]byte(`{"type":"display_volume","payload":{"level":42}}`), &command); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, err := store.CreateCommand(t.Context(), testTenant, "legacy", "test", []string{"display-01"}, command, now, now.Add(time.Minute))
	if !errors.Is(err, ErrInvalidState) {
		t.Fatalf("legacy volume error=%v, want invalid state", err)
	}
	if _, err := store.Event(t.Context(), testTenant, "legacy"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy volume event error=%v, want not found", err)
	}
}

// TestCommandValidationAndExpiryAreEnforced verifies command validation and expiry are enforced.
func TestCommandValidationAndExpiryAreEnforced(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	now := time.Now().UTC()
	_, err := store.CreateCommand(context.Background(), testTenant, "event-invalid", "test", []string{"display-01"}, instruction.Command{}, now, now.Add(time.Minute))
	if !errors.Is(err, ErrInvalidState) {
		t.Fatalf("invalid command error = %v, want invalid state", err)
	}
	if _, err := store.CreateCommand(context.Background(), testTenant, "event-expire", "test", []string{"display-01"}, instruction.NewCommand(instruction.RestartCommand{}), now, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	pending, err := store.EventAt(context.Background(), testTenant, "event-expire", now.Add(2*time.Second))
	if err != nil || pending.Deliveries[0].Status != "expired" {
		t.Fatalf("expired pending commands=%#v error=%v", pending, err)
	}
}

// TestReceiptRequiresExistingEventTarget verifies receipt requires existing event target.
func TestReceiptRequiresExistingEventTarget(t *testing.T) {
	store := openTestStore(t)
	_, err := store.SaveReceipt(context.Background(), testTenant, "missing", Receipt{AgentID: "missing", Status: "failed", Operation: "restart", Timestamp: time.Now().UTC()})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing receipt target error=%v", err)
	}
}

// TestReceiptValidationRejectsInvalidDurableData verifies receipt validation rejects invalid durable data.
func TestReceiptValidationRejectsInvalidDurableData(t *testing.T) {
	store := openTestStore(t)
	for name, receipt := range map[string]Receipt{
		"missing timestamp":            {AgentID: "display-01", Status: "failed", Operation: "restart"},
		"unknown status":               {AgentID: "display-01", Status: "unknown", Operation: "restart", Timestamp: time.Now().UTC()},
		"unknown operation":            {AgentID: "display-01", Status: "failed", Operation: "execute", Timestamp: time.Now().UTC()},
		"unqualified alert acceptance": {AgentID: "display-01", Status: "accepted", Operation: "banner", Timestamp: time.Now().UTC()},
		"hidden alert completion":      {AgentID: "display-01", Status: "completed", Operation: "border", Value: "hidden", Timestamp: time.Now().UTC()},
		"hidden non-alert":             {AgentID: "display-01", Status: "accepted", Operation: "reload", Value: "hidden", Timestamp: time.Now().UTC()},
		"nul error":                    {AgentID: "display-01", Status: "failed", Operation: "restart", Error: "bad\x00value", Timestamp: time.Now().UTC()},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := store.SaveReceipt(context.Background(), testTenant, "event", receipt); !errors.Is(err, ErrInvalidState) {
				t.Fatalf("SaveReceipt() error=%v, want invalid state", err)
			}
		})
	}
}
