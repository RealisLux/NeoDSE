// File purpose: Checks durable group configuration, inheritance and moves.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
)

// The persisted membership revision must still protect a reviewed target after restart.
func TestGroupCommandAfterReopen(t *testing.T) {
	ctx, now := t.Context(), time.Now()
	path := filepath.Join(t.TempDir(), "controller.db")
	db, err := CreatePlaintext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	putTestAgent(t, db, "lobby")
	putTestAgent(t, db, "hall")
	group, _, err := db.SaveGroup(ctx, testTenant, Group{Name: "Entrance", Members: []string{"lobby"}}, nil, "join", now)
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	reviewed := Scope{GroupID: group.ID, Revision: group.Revision}
	reopened, err := OpenPlaintext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	groups, err := reopened.Groups(ctx, testTenant)
	if err != nil || !reflect.DeepEqual(groups, []Group{group}) {
		t.Fatalf("restored groups = %+v, error = %v", groups, err)
	}
	command := instruction.NewCommand(instruction.RestartCommand{})
	targets, err := reopened.ScopeCommand(ctx, testTenant, "first", reviewed, command, now, nil)
	if err != nil || len(targets) != 1 || targets[0].AgentID != "lobby" {
		t.Fatalf("reviewed targets = %+v, error = %v", targets, err)
	}
	group.Members = []string{"hall"}
	if _, _, err := reopened.SaveGroup(ctx, testTenant, group, nil, "move", now); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.ScopeCommand(ctx, testTenant, "stale", reviewed, command, now, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale scope returned %v", err)
	}
	if _, err := reopened.Event(ctx, testTenant, "stale"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale scope left an event: %v", err)
	}
	event, err := reopened.Event(ctx, testTenant, "first")
	if err != nil || !slices.Equal(event.Targets, []string{"lobby"}) {
		t.Fatalf("committed targets changed: %+v, error = %v", event.Targets, err)
	}
}

func TestGroupPlaylistClock(t *testing.T) {
	s := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	putTestAgent(t, s, "one")
	group, _, err := s.SaveGroup(ctx, testTenant, Group{Name: "Lobby", Members: []string{}}, nil, "create", now)
	if err != nil {
		t.Fatal(err)
	}
	clock := instruction.ClockOverlay{IntervalMinutes: 10, OffsetMinutes: 5, DurationSeconds: 20}
	playlist := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://example.test/"}, Overlays: instruction.PlaylistOverlays{Clock: &clock}}
	q := Scope{group.ID, group.Revision}
	if _, err = s.PublishScope(ctx, testTenant, "empty", q, DesiredChange{Content: &playlist}, now); err != nil {
		t.Fatal(err)
	}
	empty, err := s.ScopeState(ctx, testTenant, q)
	if err != nil || empty.PlaylistCompliance == nil || len(empty.PlaylistCompliance) != 0 {
		t.Fatalf("empty group compliance: %+v %v", empty, err)
	}
	badStart := int64(instruction.MaxPlaylistStartAt + 1)
	if _, err = s.PublishScope(ctx, testTenant, "bad", q, DesiredChange{StartAt: &badStart}, now); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("invalid timing accepted for empty group: %v", err)
	}
	group.Members = []string{"one"}
	group, _, err = s.SaveGroup(ctx, testTenant, group, nil, "join", now)
	if err != nil {
		t.Fatal(err)
	}
	q.Revision = group.Revision
	start := int64(123)
	rows, err := s.PublishScope(ctx, testTenant, "sync", q, DesiredChange{StartAt: &start}, now)
	if err != nil || len(rows) != 1 || !rows[0].PlaybackOnly {
		t.Fatalf("sync: %+v %v", rows, err)
	}
	state, err := s.ScopeState(ctx, testTenant, q)
	if err != nil || state.MixedContent || state.PlaylistCompliance["one"] != "compliant" ||
		state.Content == nil || state.Content.StartAt != start || state.Content.Overlays.Clock == nil || *state.Content.Overlays.Clock != clock {
		t.Fatalf("lost group clock: %+v %v", state, err)
	}
	playlist.StartAt = start
	playlist.Overlays.Clock = nil
	rows, err = s.UpdateDesiredStates(ctx, testTenant, "remove", "test", group.Members, DesiredChange{Content: &playlist}, now)
	if err != nil || len(rows) != 1 || !rows[0].PlaybackOnly {
		t.Fatalf("clock-only removal: %+v %v", rows, err)
	}
	state, err = s.ScopeState(ctx, testTenant, q)
	if err != nil || !state.MixedContent || state.PlaylistCompliance["one"] != "modified" {
		t.Fatalf("clock difference not detected: %+v %v", state, err)
	}
	playlist.URLs = []string{"https://example.test/changed"}
	playlist.Overlays.Clock = &clock
	rows, err = s.PublishScope(ctx, testTenant, "broadcast", Scope{}, DesiredChange{Content: &playlist}, now)
	if err != nil || len(rows) != 1 || rows[0].PlaybackOnly {
		t.Fatalf("changed page needs a full application: %+v %v", rows, err)
	}
	restored, err := s.DesiredState(ctx, testTenant, "one")
	if err != nil || restored.State.Content.Overlays.Clock == nil || *restored.State.Content.Overlays.Clock != clock {
		t.Fatalf("lost broadcast clock: %+v %v", restored, err)
	}
}

func TestGroupDefaults(t *testing.T) {
	s := openTestStore(t)
	putTestAgent(t, s, "a")
	putTestAgent(t, s, "b")
	ctx, now := t.Context(), time.Now()
	save := func(g Group, from map[string]string, ev string) Group {
		t.Helper()
		result, _, err := s.SaveGroup(ctx, testTenant, g, from, ev, now)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	g := save(Group{Name: "Lobby", Members: []string{}}, nil, "create")
	h := save(Group{Name: "Hall", Members: []string{}}, nil, "hall")
	q := Scope{g.ID, g.Revision}
	c := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://example.com", "https://example.com/news"}, Interval: 5, StartAt: 123}
	publish := func(q Scope, ev string) {
		t.Helper()
		if _, err := s.PublishScope(ctx, testTenant, ev, q, DesiredChange{Content: &c}, now); err != nil {
			t.Fatal(err)
		}
	}
	publish(q, "empty")
	j := Schedule{Days: []string{"monday"}, PowerOn: "08:00", PowerOff: "17:00", Enabled: true}
	if err := s.SetSchedule(ctx, testTenant, q, "", &j, ""); err != nil {
		t.Fatal(err)
	}
	g.Members = []string{"a"}
	g = save(g, nil, "join")
	check := func(id string, at int64, n int) {
		t.Helper()
		r, err := s.DesiredState(ctx, testTenant, id)
		if err != nil || r.State.Content.StartAt != at {
			t.Fatal(r, err)
		}
		jobs, err := s.Schedule(ctx, testTenant, id)
		if err != nil || (jobs != nil) != (n == 1) {
			t.Fatal(jobs, err)
		}
	}
	check("a", 123, 1)
	check("b", 0, 0)
	if err := s.SetSchedule(ctx, testTenant, q, "", nil, ""); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	q.Revision = g.Revision
	c.StartAt = 456
	publish(Scope{}, "everyone")
	if err := s.SetSchedule(ctx, testTenant, Scope{}, "", &j, ""); err != nil {
		t.Fatal(err)
	}
	putTestAgent(t, s, "later")
	check("later", 0, 0)
	code, pairing, err := s.RequestPairing(ctx, strings.Repeat("ba", 32), Pairing{Hostname: "new-screen", Version: "v1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	a := Approval{TenantID: testTenant, AgentID: "new-screen", Code: code, RequestID: pairing.RequestID, Group: Scope{g.ID, g.Revision + 1}}
	if err = s.ApprovePairing(ctx, a, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale enrollment: %v", err)
	}
	a.Group = q
	if err = s.ApprovePairing(ctx, a, now); err != nil {
		t.Fatal(err)
	}
	check("new-screen", 456, 1)
	h.Members = []string{"a", "later"}
	if _, _, err := s.SaveGroup(ctx, testTenant, h, nil, "bad", now); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	h = save(h, map[string]string{"a": g.ID}, "move")
	check("later", 456, 1)
	check("a", 456, 1)
	if err := s.SetSchedule(ctx, testTenant, Scope{h.ID, h.Revision}, "", nil, ""); err != nil {
		t.Fatal(err)
	}
	publishClear := instruction.DefaultState().Content
	if _, err := s.PublishScope(ctx, testTenant, "clear", Scope{h.ID, h.Revision}, DesiredChange{Content: &publishClear}, now); err != nil {
		t.Fatal(err)
	}
	h.Members = append(h.Members, "b")
	h = save(h, nil, "inherit-clear")
	check("b", 0, 0)
	if err := s.DeleteGroup(ctx, testTenant, Scope{h.ID, h.Revision}); err != nil {
		t.Fatal(err)
	}
	check("a", 0, 0)
}

// A draft covers its original audience and resource. Saving a weekly schedule
// must not invalidate a playlist draft, but publishing new content must.
func TestReviewedEdits(t *testing.T) {
	s := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	putTestAgent(t, s, "a")
	fleet := Scope{}
	before, err := s.ScopeState(ctx, testTenant, fleet)
	if err != nil || before.Displays != 1 || before.ContentVersion == "" || before.ScheduleVersion == "" {
		t.Fatalf("initial scope: %+v, %v", before, err)
	}
	job := Schedule{Days: []string{"monday"}, PowerOn: "08:00", PowerOff: "17:00", Enabled: true}
	if err := s.SetSchedule(ctx, testTenant, fleet, "a", &job, "none"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSchedule(ctx, testTenant, fleet, "", nil, before.ScheduleVersion); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale removal: %v", err)
	}
	current, err := s.Schedule(ctx, testTenant, "a")
	if err != nil || current == nil || current.Version == "" || !current.Enabled {
		t.Fatalf("current schedule: %+v, %v", current, err)
	}
	change := DesiredChange{Version: before.ContentVersion, Content: &instruction.ContentState{
		Mode: instruction.ContentPlaylist, URLs: []string{"https://example.org"},
	}}
	if _, err := s.PublishScope(ctx, testTenant, "first", fleet, change, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublishScope(ctx, testTenant, "stale", fleet, change, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale broadcast: %v", err)
	}
	if _, err := s.Event(ctx, testTenant, "stale"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("stale publication left an event: %v", err)
	}
	draft, err := s.ScopeState(ctx, testTenant, fleet)
	if err != nil {
		t.Fatal(err)
	}
	putTestAgent(t, s, "b")
	if err := s.SetSchedule(ctx, testTenant, fleet, "", &job, draft.ScheduleVersion); !errors.Is(err, ErrConflict) {
		t.Fatalf("new display included without review: %v", err)
	}
	single, err := s.DesiredState(ctx, testTenant, "a")
	if err != nil {
		t.Fatal(err)
	}
	change.Version = fmt.Sprintf("%s-%d", single.Generation, single.Revision)
	for _, test := range []struct {
		id      string
		targets []string
		want    error
	}{
		{"mixed", []string{"a", "b"}, ErrInvalidState},
		{"missing", []string{"unknown"}, ErrNotFound},
		{"saved", []string{"a"}, nil},
		{"outdated", []string{"a"}, ErrConflict},
	} {
		if _, err := s.UpdateDesiredStates(ctx, testTenant, test.id, "http-api", test.targets, change, now); !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %v", test.id, err, test.want)
		}
	}
}

func TestGroupItemPrecedence(t *testing.T) {
	s := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	for _, id := range []string{"a", "b"} {
		putTestAgent(t, s, id)
	}
	g, _, err := s.SaveGroup(ctx, testTenant, Group{Name: "Hall", Members: []string{"a"}}, nil, "create", now)
	if err != nil {
		t.Fatal(err)
	}
	q := Scope{g.ID, g.Revision}
	playlist := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://example.org"}}
	change := DesiredChange{Content: &playlist}
	if _, err = s.PublishScope(ctx, testTenant, "first", q, change, now); err != nil {
		t.Fatal(err)
	}
	job := Schedule{Days: []string{"monday"}, PowerOn: "08:00", PowerOff: "17:00", Enabled: true}
	if err = s.SetSchedule(ctx, testTenant, q, "", &job, ""); err != nil {
		t.Fatal(err)
	}
	blank := instruction.DefaultState().Content
	if _, err = s.UpdateDesiredStates(ctx, testTenant, "single", "http-api", []string{"a"}, DesiredChange{Content: &blank}, now); err != nil {
		t.Fatal(err)
	}
	if err = s.SetSchedule(ctx, testTenant, Scope{}, "a", nil, ""); err != nil {
		t.Fatal(err)
	}
	g.Members = append(g.Members, "b")
	g, _, err = s.SaveGroup(ctx, testTenant, g, nil, "join", now)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteGroup(ctx, testTenant, q); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	q.Revision = g.Revision
	check := func(content, schedule bool) {
		t.Helper()
		state, err := s.ScopeState(ctx, testTenant, q)
		if err != nil || state.MixedContent != content || state.MixedSchedule != schedule || state.Content == nil || state.Content.Mode != instruction.ContentPlaylist || state.Schedule == nil {
			t.Fatalf("group state %+v, %v", state, err)
		}
	}
	check(true, true)
	if _, err = s.PublishScope(ctx, testTenant, "second", q, change, now); err != nil {
		t.Fatal(err)
	}
	check(false, true)
	if err = s.SetSchedule(ctx, testTenant, Scope{}, "", &job, ""); err != nil {
		t.Fatal(err)
	}
	check(false, false)
}

func TestGroupPlaylistCompliance(t *testing.T) {
	s := openTestStore(t)
	ctx, now := t.Context(), time.Now()
	for _, id := range []string{"a", "b"} {
		putTestAgent(t, s, id)
	}
	g, _, err := s.SaveGroup(ctx, testTenant, Group{Name: "Lobby", Members: []string{"a", "b"}}, nil, "join", now)
	if err != nil {
		t.Fatal(err)
	}
	q := Scope{g.ID, g.Revision}
	check := func(a, b string, mixed bool) {
		t.Helper()
		state, err := s.ScopeState(ctx, testTenant, q)
		if err != nil || state.MixedContent != mixed || !reflect.DeepEqual(state.PlaylistCompliance, map[string]string{"a": a, "b": b}) {
			t.Fatalf("unexpected compliance: %+v %v", state, err)
		}
	}
	publish := func(event string, q Scope, c instruction.ContentState) {
		t.Helper()
		if _, err := s.PublishScope(ctx, testTenant, event, q, DesiredChange{Content: &c}, now); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(event string, c instruction.ContentState) {
		t.Helper()
		if _, err := s.UpdateDesiredStates(ctx, testTenant, event, "http-api", []string{"b"}, DesiredChange{Content: &c}, now); err != nil {
			t.Fatal(err)
		}
	}
	check("no_default", "no_default", false)
	c := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://example.org/a", "https://example.org/b"}, Interval: 10, StartAt: 123}
	edit("first", c)
	check("no_default", "no_default", true)
	publish("publish", q, c)
	check("compliant", "compliant", false)
	for i, change := range []func(*instruction.ContentState){
		func(v *instruction.ContentState) { v.URLs = []string{c.URLs[1], c.URLs[0]} },
		func(v *instruction.ContentState) { v.StartAt++ },
		func(v *instruction.ContentState) { v.Interval++ },
		func(v *instruction.ContentState) { v.Durations = []int{0, 20} },
		func(v *instruction.ContentState) { v.ProxyAllow = []string{"https://cdn.example.org"} },
	} {
		local := c
		change(&local)
		edit(fmt.Sprintf("edit-%d", i), local)
		check("compliant", "modified", true)
	}
	c.Durations = []int{0, 0}
	edit("restore", c)
	check("compliant", "compliant", false)
	publish("remove", q, instruction.DefaultState().Content)
	check("compliant", "compliant", false)
	edit("replace", c)
	check("compliant", "modified", true)
	publish("broadcast", Scope{}, c)
	check("compliant", "compliant", false)
}
