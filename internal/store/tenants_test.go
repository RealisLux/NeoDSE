// File purpose: Verifies transactional tenant isolation and identity lifecycle.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

const otherTenant = "22222222222222222222222222222222"

func TestTenantOwnership(t *testing.T) {
	db := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	putTestAgent(t, db, "alpha")
	if err := db.CreateTenant(ctx, otherTenant, "Other", "", now); err != nil {
		t.Fatal(err)
	}
	expires := now.Add(time.Minute)
	if err := db.Invite(ctx, otherTenant, "alpha", "token", true, expires); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := db.RemoveAgent(ctx, otherTenant, "alpha"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := db.Invite(ctx, otherTenant, "beta", "token", false, expires); err != nil {
		t.Fatal(err)
	}
	if err := db.Invite(ctx, testTenant, "beta", "other", false, expires); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := db.DeleteTenant(ctx, otherTenant, now); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := db.Redeem(ctx, "beta", "token", strings.Repeat("b", 64), now); err != nil {
		t.Fatal(err)
	}

	command := instruction.NewCommand(instruction.RebootCommand{})
	targets := []string{"alpha", "beta"}
	if _, err := db.CreateCommand(ctx, testTenant, "mixed", "test", targets, command, now, expires); err == nil {
		t.Fatal("mixed command committed")
	}
	if _, err := db.Event(ctx, testTenant, "mixed"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	before, err := db.DesiredState(ctx, testTenant, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	content := before.State.Content
	if _, err := db.UpdateDesiredStates(ctx, testTenant, "mixed-state", "test", targets, DesiredChange{Content: &content}, now); err == nil {
		t.Fatal("mixed publication committed")
	}
	after, err := db.DesiredState(ctx, testTenant, "alpha")
	if err != nil || after.Revision != before.Revision {
		t.Fatalf("partial publication: %+v %v", after, err)
	}

	if _, err := db.CreateCommand(ctx, testTenant, "first", "test", targets[:1], command, now, expires); err != nil {
		t.Fatal(err)
	}
	if claimed, err := db.ClaimDelivery(ctx, otherTenant, "first", "alpha", now); err != nil || claimed {
		t.Fatal("another tenant claimed a delivery", err)
	}
	if _, err := db.SaveReceipt(ctx, otherTenant, "first", Receipt{AgentID: "alpha", Operation: "reboot", Status: "completed", Timestamp: now}); !errors.Is(err, ErrNotFound) {
		t.Fatal("another tenant recorded a receipt", err)
	}
	if err := db.RejectDelivery(ctx, otherTenant, "first", "alpha"); err != nil {
		t.Fatal(err)
	}
	if pending, err := db.PendingCommands(ctx, testTenant, "alpha", now, 10); err != nil || len(pending) != 1 {
		t.Fatal("delivery was modified by another tenant", pending, err)
	}
	if pending, err := db.PendingCommands(ctx, otherTenant, "alpha", expires, 10); err != nil || len(pending) != 0 {
		t.Fatal(pending, err)
	}
	if event, err := db.Event(ctx, testTenant, "first"); err != nil || event.Deliveries[0].Status != "queued" {
		t.Fatalf("tenant changed another tenant's expiry: %+v %v", event, err)
	}
	if err := db.RemoveAgent(ctx, testTenant, "alpha"); err != nil {
		t.Fatal(err)
	}
	if err := db.Invite(ctx, otherTenant, "alpha", "new", false, expires); err != nil {
		t.Fatal(err)
	}
	if err := db.Redeem(ctx, "alpha", "new", strings.Repeat("a", 64), now); err != nil {
		t.Fatal(err)
	}
	fresh, err := db.DesiredState(ctx, otherTenant, "alpha")
	if err != nil || fresh.Generation == before.Generation {
		t.Fatal(fresh, err)
	}
	if pending, err := db.PendingCommands(ctx, otherTenant, "alpha", now, 10); err != nil || len(pending) != 0 {
		t.Fatal(pending, err)
	}
	if _, err := db.Event(ctx, otherTenant, "first"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestGlobalAdministratorHasNoMemberships(t *testing.T) {
	db := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	if err := db.CreateTenant(ctx, testTenant, "Test", "", now); err != nil {
		t.Fatal(err)
	}
	input := AccountInput{Name: "Operator"}
	account, _, err := db.CreateAccount(ctx, input, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ReplaceMembership(ctx, testTenant, account.ID, []string{"viewer"}); err != nil {
		t.Fatal(err)
	}
	if err := db.ReplaceMembership(ctx, testTenant, account.ID, []string{"viewer", "administrator"}); err == nil {
		t.Fatal("tenant administrator granted")
	}
	if grants, err := db.Memberships(ctx, testTenant); err != nil || len(grants) != 1 || len(grants[0].Roles) != 1 {
		t.Fatal(grants, err)
	}
	input.Administrator = true
	if _, err := db.ReplaceAccount(ctx, account.ID, input, now); err != nil {
		t.Fatal(err)
	}
	if err := db.ReplaceMembership(ctx, testTenant, account.ID, []string{"viewer"}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if tenants, err := db.Tenants(ctx, account.ID); err != nil || len(tenants) != 1 || len(tenants[0].Roles) != 0 {
		t.Fatal(tenants, err)
	}
	input.Administrator = false
	if _, err := db.ReplaceAccount(ctx, account.ID, input, now); err != nil {
		t.Fatal(err)
	}
	if tenants, err := db.Tenants(ctx, account.ID); err != nil || len(tenants) != 0 {
		t.Fatal(tenants, err)
	}
}
