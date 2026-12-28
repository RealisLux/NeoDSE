// File purpose: Verifies atomic desired-state updates, normalized playlist storage, proxy policy derivation, and rollback.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

func TestUpdateDesiredStatesPersistsCompleteTypedState(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx, now := t.Context(), time.Now().UTC()
	content := instruction.ContentState{
		Mode: instruction.ContentPlaylist, URLs: []string{"https://example.test/z", "https://example.test/a"},
		ProxyAllow: []string{"https://example.test/assets/", "https://assets.test/"},
		Interval:   30, Durations: []int{15, 0}, StartAt: now.Unix(),
	}
	records, err := store.UpdateDesiredStates(ctx, testTenant, "event-state", "test", []string{"display-01"}, DesiredChange{Content: &content}, now)
	if err != nil || len(records) != 1 || records[0].Revision != 2 {
		t.Fatalf("updated records = %#v, error = %v", records, err)
	}
	restored, err := store.DesiredState(ctx, testTenant, "display-01")
	if err != nil || !reflect.DeepEqual(restored, records[0]) {
		t.Fatalf("display state = %#v, error = %v", restored, err)
	}
	scope, err := store.ScopeState(ctx, testTenant, Scope{})
	if err != nil || scope.MixedContent || !reflect.DeepEqual(scope.Content, &content) {
		t.Fatalf("scope state = %#v, error = %v", scope, err)
	}
	for _, origin := range []string{"https://example.test:443", "https://assets.test:443"} {
		if allowed, err := store.ProxyAllowed(ctx, testTenant, "display-01", origin); err != nil || !allowed {
			t.Fatalf("derived proxy target %s allowed=%t error=%v", origin, allowed, err)
		}
	}
}

func TestDesiredStateUpdateRollsBackAllTargets(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx, now := t.Context(), time.Now()
	content := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://example.test"}}
	for _, test := range []struct {
		event   string
		targets []string
		want    error
	}{
		{"empty", nil, ErrInvalidState},
		{"partial", []string{"display-01", "missing"}, ErrNotFound},
	} {
		records, err := store.UpdateDesiredStates(ctx, testTenant, test.event, "test", test.targets, DesiredChange{Content: &content}, now)
		if !errors.Is(err, test.want) || records != nil {
			t.Fatalf("%s returned %+v, error %v", test.event, records, err)
		}
		if _, err = store.Event(ctx, testTenant, test.event); !errors.Is(err, ErrNotFound) {
			t.Fatalf("rolled-back event %s error = %v", test.event, err)
		}
	}
	restored, err := store.DesiredState(ctx, testTenant, "display-01")
	if err != nil || restored.Revision != 1 || restored.State.Content.Mode != instruction.ContentDefault {
		t.Fatalf("partial state escaped rollback: %#v, error %v", restored, err)
	}
}

// TestDesiredStateUpdateRejectsDuplicateEventsAndUnknownTargets verifies failed updates leave no state behind.
func TestDesiredStateUpdateRejectsDuplicateEventsAndUnknownTargets(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx := t.Context()
	now := time.Now().UTC()
	if _, err := store.UpdateDesiredStates(ctx, testTenant, "event-unique", "test", []string{"display-01"}, DesiredChange{}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateDesiredStates(ctx, testTenant, "event-unique", "test", []string{"display-01"}, DesiredChange{}, now); err == nil {
		t.Fatal("duplicate event was accepted")
	}
	if _, err := store.UpdateDesiredStates(ctx, testTenant, "event-missing-target", "test", []string{"missing"}, DesiredChange{}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown target error = %v, want not found", err)
	}
	if _, err := store.Event(ctx, testTenant, "event-missing-target"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partial event error = %v, want not found", err)
	}
}

func TestPlaylistTimingRequiresAuthoritativePlaylist(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	startAt := time.Now().Unix()
	_, err := store.UpdateDesiredStates(t.Context(), testTenant, "event-sync", "test", []string{"display-01"}, DesiredChange{StartAt: &startAt}, time.Now())
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("default-state sync error = %v, want conflict", err)
	}
}

func TestDesiredStateRejectsInvalidChangeAndCorruptTimestamp(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	invalid := instruction.ContentState{Mode: instruction.ContentDefault, URLs: []string{"https://example.test"}}
	_, err := store.UpdateDesiredStates(t.Context(), testTenant, "event-invalid", "test", []string{"display-01"}, DesiredChange{Content: &invalid}, time.Now())
	if !errors.Is(err, ErrInvalidState) {
		t.Fatalf("invalid desired change error=%v", err)
	}
	if _, err := store.db.Exec(`UPDATE desired_states SET updated_at='not-a-time' WHERE agent_id='display-01'`); err != nil {
		t.Fatal(err)
	}
	if record, err := store.DesiredState(t.Context(), testTenant, "display-01"); err == nil || !reflect.DeepEqual(record, DesiredRecord{}) {
		t.Fatalf("corrupt desired-state timestamp returned %+v, error %v", record, err)
	}
}

// TestDesiredStateReadsOneSnapshot checks that concurrent edits never combine
// one revision's metadata with another revision's playlist or proxy policy.
func TestDesiredStateReadsOneSnapshot(t *testing.T) {
	store := openTestStore(t)
	putTestAgent(t, store, "display-01")
	ctx := t.Context()
	done := make(chan error, 1)
	go func() {
		for i := 1; i <= 200; i++ {
			origin := fmt.Sprintf("https://revision-%d.example.test", i)
			content := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{origin, origin + "/b"}, ProxyAllow: []string{origin}, Interval: instruction.MinPlaylistInterval + i}
			if _, err := store.UpdateDesiredStates(ctx, testTenant, fmt.Sprintf("event-%d", i), "test", []string{"display-01"}, DesiredChange{Content: &content}, time.Now()); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	// Join the writer even when an inconsistent read makes the test fail early.
	defer func() {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for range 200 {
		record, err := store.DesiredState(ctx, testTenant, "display-01")
		if err != nil {
			t.Fatal(err)
		}
		if record.Revision == 1 {
			continue
		}
		origin := fmt.Sprintf("https://revision-%d.example.test", record.Revision-1)
		content := record.State.Content
		if content.Interval != instruction.MinPlaylistInterval+int(record.Revision-1) || len(content.URLs) != 2 || content.URLs[0] != origin || len(content.ProxyAllow) != 1 || content.ProxyAllow[0] != origin {
			t.Fatalf("read combined different committed revisions: %#v", record)
		}
	}
}
