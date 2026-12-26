// File purpose: Verifies command constraints and cascades for screen borders.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

func TestScreenBorderConstraints(t *testing.T) {
	ctx := t.Context()
	db := openTestStore(t)
	putTestAgent(t, db, "display-01")
	now := time.Now()
	border := instruction.NewCommand(instruction.BorderCommand{Severity: "warning", DurationSeconds: 30})
	if _, err := db.CreateCommand(ctx, testTenant, "border", "test", []string{"display-01"}, border, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateCommand(ctx, testTenant, "queued", "test", []string{"display-01"}, border, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimDelivery(ctx, testTenant, "border", "display-01", now); err != nil || !ok {
		t.Fatalf("claim=%t error=%v", ok, err)
	}
	if _, err := db.SaveReceipt(ctx, testTenant, "border", Receipt{AgentID: "display-01", Status: "completed", Operation: "border", Timestamp: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE event_targets SET operation='unknown' WHERE event_id='border'`); err == nil {
		t.Fatal("missing receipt operation constraint")
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE event_targets SET expires_at=NULL WHERE event_id='queued'`); err == nil {
		t.Fatal("missing expiry constraint")
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM command_events WHERE event_id IN ('border','queued')`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"command_receipts", "event_targets"} {
		var count int
		if err := db.db.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE event_id IN ('border','queued')").Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s cascade lost: count=%d error=%v", table, count, err)
		}
	}
}
