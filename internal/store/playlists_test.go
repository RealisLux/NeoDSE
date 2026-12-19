// File purpose: Tests shared playlist membership, revision checks and atomic publication.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

func TestSharedPlaylistRevisions(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "linked")
	putTestAgent(t, db, "copy")
	ctx, now := t.Context(), time.Now()
	p := Playlist{
		Name: "Morning", Links: []string{"linked"},
		Content: instruction.ContentState{
			Mode: instruction.ContentPlaylist, Interval: 15, Durations: []int{30, 0},
			URLs: []string{"https://example.test/a", "https://example.test/b"},
		},
	}
	saved, records, err := db.PublishPlaylist(ctx, testTenant, "create", p, []string{"copy"}, now)
	if err != nil || saved.ID == "" || saved.Revision != 1 || len(records) != 2 {
		t.Fatalf("create: playlist=%+v records=%d err=%v", saved, len(records), err)
	}
	lists, err := db.Playlists(ctx, testTenant)
	if err != nil || len(lists) != 1 || lists[0].ID != saved.ID || !slices.Equal(lists[0].Links, p.Links) {
		t.Fatalf("library: %+v err=%v", lists, err)
	}
	edit := lists[0]
	edit.Content.Durations = []int{45, 0}
	updated, records, err := db.PublishPlaylist(ctx, testTenant, "edit", edit, nil, now)
	if err != nil || updated.Revision != 2 || len(records) != 1 || records[0].AgentID != "linked" {
		t.Fatalf("edit: playlist=%+v records=%+v err=%v", updated, records, err)
	}
	if _, _, err := db.PublishPlaylist(ctx, testTenant, "stale", saved, nil, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale edit: %v", err)
	}
	if err := db.DeletePlaylist(ctx, testTenant, saved.ID, saved.Revision); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale delete: %v", err)
	}
	if err := db.DeletePlaylist(ctx, testTenant, updated.ID, updated.Revision); err != nil {
		t.Fatal(err)
	}
	if lists, err := db.Playlists(ctx, testTenant); err != nil || len(lists) != 0 {
		t.Fatalf("library after deletion: %+v err=%v", lists, err)
	}
	for id, want := range map[string][]int{"linked": edit.Content.Durations, "copy": p.Content.Durations} {
		record, err := db.DesiredState(ctx, testTenant, id)
		content := record.State.Content
		if err != nil || content.StartAt != now.Unix() || !slices.Equal(content.Durations, want) {
			t.Fatalf("%s snapshot after deletion: %+v err=%v", id, content, err)
		}
	}
}

func TestPlaylistPublicationRollback(t *testing.T) {
	db := openTestStore(t)
	putTestAgent(t, db, "display")
	ctx, now := t.Context(), time.Now()
	p := Playlist{
		Name: "Lobby", Links: []string{"display"},
		Content: instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://example.test"}},
	}
	if _, _, err := db.PublishPlaylist(ctx, testTenant, "duplicate", p, []string{"display"}, now); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("linked and copied to the same display: %v", err)
	}
	if _, _, err := db.PublishPlaylist(ctx, testTenant, "publish", p, []string{"missing"}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing target: %v", err)
	}
	if lists, err := db.Playlists(ctx, testTenant); err != nil || len(lists) != 0 {
		t.Fatalf("library after rollback: %+v err=%v", lists, err)
	}
	if record, err := db.DesiredState(ctx, testTenant, "display"); err != nil || record.State.Content.Mode != instruction.ContentDefault {
		t.Fatalf("snapshot after rollback: %+v err=%v", record, err)
	}
	if _, err := db.Event(ctx, testTenant, "publish"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("event after rollback: %v", err)
	}
}
