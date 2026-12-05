// File purpose: Verifies the canonical timestamp constraints used by indexed queries.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"errors"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/ncruces/go-sqlite3"
)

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
