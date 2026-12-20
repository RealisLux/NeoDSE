// File purpose: Checks durable group configuration, inheritance and moves.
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
	if err := s.SetScopeSchedule(ctx, testTenant, q, &j); err != nil {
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
		jobs, err := s.Schedules(ctx, testTenant, id)
		if err != nil || len(jobs) != n {
			t.Fatal(jobs, err)
		}
	}
	check("a", 123, 1)
	check("b", 0, 0)
	if err := s.SetScopeSchedule(ctx, testTenant, q, nil); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	q.Revision = g.Revision
	c.StartAt = 456
	publish(Scope{}, "everyone")
	if err := s.SetScopeSchedule(ctx, testTenant, Scope{}, &j); err != nil {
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
	if err := s.SetScopeSchedule(ctx, testTenant, Scope{h.ID, h.Revision}, nil); err != nil {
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
	if err = s.SetScopeSchedule(ctx, testTenant, q, &job); err != nil {
		t.Fatal(err)
	}
	blank := instruction.DefaultState().Content
	if _, err = s.UpdateDesiredStates(ctx, testTenant, "single", "http-api", []string{"a"}, DesiredChange{Content: &blank}, now); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteSchedule(ctx, testTenant, "a", "a"); err != nil {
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
	if err = s.SetScopeSchedule(ctx, testTenant, Scope{}, &job); err != nil {
		t.Fatal(err)
	}
	check(false, false)
}
