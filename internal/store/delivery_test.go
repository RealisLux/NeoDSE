// File purpose: Tests crash recovery, exclusive claims, expiry, and receipt resolution.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

// TestDeliveryTransitionsRollbackOnStorageFailure prevents failed transitions from granting authority.
func TestDeliveryTransitionsRollbackOnStorageFailure(t *testing.T) {
	for _, operation := range []string{"claim", "reject", "expire", "recover"} {
		t.Run(operation, func(t *testing.T) {
			db := openTestStore(t)
			putTestAgent(t, db, "display")
			ctx := context.Background()
			now := time.Now().UTC()
			if _, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.RebootCommand{}), now, now.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, err := db.db.Exec(`CREATE TRIGGER fail_transition BEFORE UPDATE ON event_targets BEGIN SELECT RAISE(ABORT,'simulated write failure'); END`); err != nil {
				t.Fatal(err)
			}
			var err error
			switch operation {
			case "claim":
				var claimed bool
				claimed, err = db.ClaimDelivery(ctx, testTenant, "event", "display", now)
				if claimed {
					t.Fatal("failed claim allowed transmission")
				}
			case "reject":
				err = db.RejectDelivery(ctx, testTenant, "event", "display", "agent offline")
			case "expire":
				err = db.ExpireDeliveries(ctx, now.Add(2*time.Minute))
			case "recover":
				err = db.RecoverDeliveries(ctx)
			}
			if err == nil {
				t.Fatal("storage failure was hidden")
			}
			state, err := db.Event(ctx, testTenant, "event")
			if err != nil || state.Deliveries[0].Status != "queued" {
				t.Fatal("partial outcome committed")
			}
		})
	}
}

// TestCancelledDeliveryWorkCannotClaimAuthority verifies shutdown cancellation at the store boundary.
func TestCancelledDeliveryWorkCannotClaimAuthority(t *testing.T) {
	db := openTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if claimed, err := db.ClaimDelivery(ctx, testTenant, "event", "display", time.Now()); claimed || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled claim: %t %v", claimed, err)
	}
	for _, err := range []error{db.RejectDelivery(ctx, testTenant, "event", "display", "agent offline"), db.ExpireDeliveries(ctx, time.Now()), db.RecoverDeliveries(ctx)} {
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled work: %v", err)
		}
	}
	if _, err := db.EventAt(ctx, testTenant, "event", time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestReceiptInsertFailureRollsBackOutcome(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "display")
	ctx := context.Background()
	now := time.Now().UTC()
	_, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.RebootCommand{}), now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := db.ClaimDelivery(ctx, testTenant, "event", "display", now); err != nil || !claimed {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`CREATE TRIGGER fail_receipt BEFORE INSERT ON command_receipts BEGIN SELECT RAISE(ABORT,'simulated disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	receipt := Receipt{AgentID: "display", Operation: "reboot", Status: "accepted", Timestamp: now}
	if recorded, err := db.SaveReceipt(ctx, testTenant, "event", receipt); err == nil || recorded {
		t.Fatal("failed receipt committed")
	}
	state, err := db.Event(ctx, testTenant, "event")
	if err != nil || state.Deliveries[0].Status != "uncertain" || len(state.Receipts) != 0 || !state.UpdatedAt.Equal(now) {
		t.Fatalf("partial receipt survived rollback: %+v %v", state, err)
	}
}

func TestRestartRejectsAllUnclaimedCommandsAndPreservesDesiredState(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "display")
	ctx, now := t.Context(), time.Now()
	if _, err := db.CreateStateEvent(ctx, testTenant, "state", "test", "display", now); err != nil {
		t.Fatal(err)
	}
	for i := range 130 {
		if _, err := db.CreateCommand(ctx, testTenant, fmt.Sprint(i), "test", []string{"display"}, instruction.NewCommand(instruction.ReloadCommand{}), now, now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.RecoverDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.db.QueryRow(`SELECT count(*) FROM event_targets WHERE delivery_status='rejected' AND operation='reload'`).Scan(&count); err != nil || count != 130 {
		t.Fatalf("rejected=%d error=%v", count, err)
	}
	if event, err := db.Event(ctx, testTenant, "state"); err != nil || event.Deliveries[0].Status != "queued" {
		t.Fatalf("desired state lost: %+v %v", event, err)
	}
}

// TestClaimSurvivesReopen models death after commit but before or after transmission.
func TestClaimSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "controller.db")
	db, err := Create(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := enrollTestKey(ctx, db, "display", strings.Repeat("ab", 32), false, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.RebootCommand{}), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimDelivery(ctx, testTenant, "event", "display", now)
	if err != nil || !claimed {
		t.Fatalf("claim: %v %v", claimed, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pending, err := db.ClaimDelivery(ctx, testTenant, "event", "display", now)
	if err != nil || pending {
		t.Fatalf("retry after crash: %v %v", pending, err)
	}
	event, err := db.Event(ctx, testTenant, "event")
	if err != nil || event.Deliveries[0].Status != "uncertain" {
		t.Fatalf("outcome: %#v %v", event, err)
	}
	if _, err := db.SaveReceipt(ctx, testTenant, "event", Receipt{AgentID: "display", Status: "accepted", Operation: "reboot", Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SaveReceipt(ctx, testTenant, "event", Receipt{AgentID: "display", Status: "received", Operation: "reboot", Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	event, err = db.Event(ctx, testTenant, "event")
	if err != nil || event.Deliveries[0].Status != "accepted" {
		t.Fatalf("receipt regression: %#v %v", event, err)
	}
}

// TestConcurrentDeliveryClaims permits exactly one claimant for an event target.
func TestConcurrentDeliveryClaims(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "display")
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.ReloadCommand{}), now, now.Add(time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	var winners atomic.Int32
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			claimed, err := db.ClaimDelivery(ctx, testTenant, "event", "display", now)
			if err != nil {
				t.Error(err)
			}
			if claimed {
				winners.Add(1)
			}
		})
	}
	group.Wait()
	if winners.Load() != 1 {
		t.Fatalf("claimants: %d", winners.Load())
	}
}

// TestExpiredClaimCannotSend checks expiry without relying on retention scheduling.
func TestExpiredClaimCannotSend(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "display")
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.ReloadCommand{}), now, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if claimed, err := db.ClaimDelivery(ctx, testTenant, "event", "display", now.Add(time.Second)); err != nil || claimed {
		t.Fatalf("expired claim %v %v", claimed, err)
	}
	if err := db.ExpireDeliveries(ctx, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	event, err := db.Event(ctx, testTenant, "event")
	if err != nil || event.Deliveries[0].Status != "expired" {
		t.Fatalf("expiry %#v %v", event, err)
	}
}

// TestDeliveryWithinExpirySecond keeps commands visible through the last nanosecond of their lifetime.
func TestDeliveryWithinExpirySecond(t *testing.T) {
	for _, fraction := range []time.Duration{0, 100 * time.Millisecond} {
		t.Run(fraction.String(), func(t *testing.T) {
			db := openTestStore(t)
			putTestAgent(t, db, "display")
			ctx := context.Background()
			now := time.Date(2026, 9, 20, 12, 0, 0, 0, time.UTC).Add(fraction)
			expires := now.Add(time.Nanosecond)
			if _, err := db.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.ReloadCommand{}), now.Add(-time.Second), expires); err != nil {
				t.Fatal(err)
			}
			pending, err := db.EventAt(ctx, testTenant, "event", now)
			if err != nil || pending.Deliveries[0].Status != "queued" {
				t.Fatalf("live command hidden: %#v, %v", pending, err)
			}
			pending, err = db.EventAt(ctx, testTenant, "event", expires)
			if err != nil || pending.Deliveries[0].Status != "expired" {
				t.Fatalf("expired command visible: %#v, %v", pending, err)
			}
		})
	}
}
