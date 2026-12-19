// File purpose: Exercises named playlist publication, tenant authorization and independent copies.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
)

func TestPlaylistLibrary(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "alpha", "beta", "gamma")
	s.sendOverride = func(string, protocol.Frame) error { return nil }
	delete(s.sessions, "beta")
	handler, token := testAPI(t, s)
	_, viewer, err := testOperator(t, s, "viewer", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	call := func(bearer, method, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, testBase+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s got %d, want %d: %s", method, path, res.Code, want, res.Body)
		}
		return res.Body.String()
	}
	library := func() store.Playlist {
		t.Helper()
		var lists []store.Playlist
		if err := json.Unmarshal([]byte(call(token, "GET", "/playlists", "", 200)), &lists); err != nil || len(lists) != 1 {
			t.Fatalf("library: %v %v", err, lists)
		}
		return lists[0]
	}
	state := func(id string) store.DesiredRecord {
		t.Helper()
		r, err := s.store.DesiredState(t.Context(), testTenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, method := range []string{"GET", "POST", "DELETE"} {
		path := "/playlists"
		if method == "DELETE" {
			path += "/abc?revision=1"
		}
		call(viewer, method, path, "", http.StatusForbidden)
	}
	content := `{"mode":"playlist","urls":["https://example.test/a","https://example.test/b"],"durations":[30,0],"interval":15,"proxy_allow":["https://cdn.example"]}`
	body := `{"playlist":{"name":"Morning","links":["alpha","beta"],"content":` + content + `},"copies":["gamma"]}`
	for _, bad := range []string{"[]", "[0]", "[0,9]", "[86401,10]", "[0,0,0]"} {
		call(token, "POST", "/playlists", strings.Replace(body, "[30,0]", bad, 1), 400)
	}
	call(token, "POST", "/playlists", strings.Replace(body, "gamma", "alpha", 1), 400)
	other := strings.Repeat("2", 32)
	if err := s.store.CreateTenant(t.Context(), other, "Other", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := pairTestDevice(t.Context(), s.store, other, "foreign", strings.Repeat("a", 64), false, time.Now()); err != nil {
		t.Fatal(err)
	}
	call(token, "POST", "/playlists", strings.Replace(body, "gamma", "foreign", 1), 404)
	if state("alpha").Revision != 1 || strings.TrimSpace(call(token, "GET", "/playlists", "", 200)) != "[]" {
		t.Fatal("partial publication")
	}
	response := call(token, "POST", "/playlists", body, 202)
	if !strings.Contains(response, "event_id") {
		t.Fatal(response)
	}
	p := library()
	if p.Revision != 1 || !slices.Equal(p.Links, []string{"alpha", "beta"}) || p.Content.StartAt == 0 {
		t.Fatal(p)
	}
	for _, id := range []string{"alpha", "beta", "gamma"} {
		c := state(id).State.Content
		if !slices.Equal(c.Durations, []int{30, 0}) || c.StartAt != p.Content.StartAt || !slices.Equal(c.ProxyAllow, p.Content.ProxyAllow) {
			t.Fatalf("bad snapshot %s: %+v", id, c)
		}
	}
	call(token, "POST", "/playlists", body, 409)
	update := func(p store.Playlist, want int) {
		t.Helper()
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		call(token, "POST", "/playlists", `{"playlist":`+string(b)+`}`, want)
	}
	slices.Reverse(p.Content.URLs)
	slices.Reverse(p.Content.Durations)
	update(p, 202)
	update(p, 409)
	if state("beta").State.Content.Durations[1] != 30 || state("gamma").Revision != 2 {
		t.Fatal("copy followed shared change or offline target missed it")
	}
	p = library()
	p.Links = []string{"alpha"}
	update(p, 202)
	if state("beta").Revision != 3 {
		t.Fatal("unlink changed snapshot")
	}
	p = library()
	call(token, "PUT", "/agents/alpha/playlist", `{"urls":["https://local.example"]}`, 202)
	update(p, 409)
	p = library()
	if len(p.Links) != 0 {
		t.Fatal("local edit still linked")
	}
	update(p, 200)
	p = library()
	call(token, "DELETE", fmt.Sprintf("/playlists/%s?revision=%d", p.ID, p.Revision), "", 204)
	call(token, "POST", "/playlists", `{"playlist":{"links":[],"content":`+content+`},"copies":["beta"]}`, 202)
	if !slices.Equal(state("beta").State.Content.Durations, []int{30, 0}) {
		t.Fatal("missing anonymous copy")
	}
	if state("alpha").State.Content.URLs[0] != "https://local.example" {
		t.Fatal("delete changed local copy")
	}
}
