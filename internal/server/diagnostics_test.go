// File purpose: Checks diagnostic access, framing, redaction and revocation with the production API.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
)

func TestDiagnosticsAccess(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "agent")
	handler, admin := testAPI(t, s)
	_, viewer, err := testOperator(t, s, "viewer", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("a", 32)
	if err := s.store.CreateTenant(t.Context(), other, "Other", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	path := testBase + "/agents/agent/diagnostics"
	// A relay that stops before the journal is ready must not return 200.
	session := s.sessions["agent"]
	s.sendOverride = func(_ string, _ protocol.Frame) error {
		session.diagnostics.Load().cancel()
		return nil
	}
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{path, "", 401}, {path, viewer, 403}, {path + "?unit=other", admin, 400},
		{"/api/v1/tenants/" + other + "/agents/agent/diagnostics", admin, 404},
		{testBase + "/agents/broadcast/diagnostics", admin, 404},
		{path, admin, 503},
	} {
		request := httptest.NewRequest("GET", tc.path, nil)
		request.Header.Set("Authorization", "Bearer "+tc.token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Errorf("%s got %d want %d", tc.path, response.Code, tc.want)
		}
	}
	if session.diagnostics.Load() != nil {
		t.Fatal("failed startup retained the diagnostics slot")
	}
}

func TestDiagnosticsRelay(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "agent")
	handler, admin := testAPI(t, s)
	account, token, err := testOperator(t, s, "support", RoleSupport)
	if err != nil {
		t.Fatal(err)
	}
	session := s.sessions["agent"]
	key := session.keys[keyderivation.TransportDiagnostics]
	stopped := make(chan struct{}, 1)
	s.sendOverride = func(id string, f protocol.Frame) error {
		var m protocol.Diagnostics
		if f.Type != "diagnostics" || protocol.Decode(f.Payload, &m) != nil {
			return fmt.Errorf("unexpected frame")
		}
		sig, err := protocol.SignDiagnostics(m, key)
		if err != nil || !protocol.Verify(m.Signature, sig) {
			return fmt.Errorf("bad control signature")
		}
		if m.Action == "stop" {
			stopped <- struct{}{}
			return nil
		}
		if m.Action != "start" {
			return fmt.Errorf("wrong action")
		}
		for i, action := range []string{"ready", "entries"} {
			m.Action = action
			m.Sequence = uint64(i + 1)
			if i == 1 {
				m.Entries = []protocol.LogEntry{{Time: time.Now().UnixMicro(), Service: "gtk", Level: "warning", Message: "load failed https://host/private?token=secret"}}
			}
			m.Signature, err = protocol.SignDiagnostics(m, key)
			if err != nil {
				return err
			}
			b, err := json.Marshal(m)
			if err != nil {
				return err
			}
			if err = s.handleDiagnosticFrame(id, b); err != nil {
				return err
			}
			if s.handleDiagnosticFrame(id, b) == nil {
				return fmt.Errorf("replayed diagnostics accepted")
			}
		}
		return nil
	}
	host := httptest.NewServer(handler)
	defer host.Close()
	client := &http.Client{Timeout: 12 * time.Second}
	open := func(tok string) *http.Response {
		req, err := http.NewRequest("GET", host.URL+testBase+"/agents/agent/diagnostics", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	first := open(token)
	defer first.Body.Close()
	if first.StatusCode != 200 || first.Header.Get("Content-Type") != "application/x-ndjson" || first.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected response %d %v", first.StatusCode, first.Header)
	}
	decoder := json.NewDecoder(first.Body)
	var entry protocol.LogEntry
	if err := decoder.Decode(&entry); err != nil || entry.Service != "gtk" || strings.Contains(entry.Message, "host") || strings.Contains(entry.Message, "secret") {
		t.Fatal(entry, err)
	}
	second := open(admin)
	second.Body.Close()
	if second.StatusCode != 409 {
		t.Fatal("concurrent viewer accepted", second.StatusCode)
	}
	if err := s.store.ReplaceMembership(t.Context(), testTenant, account.ID, []string{string(RoleViewer)}, store.MembershipAccess{Admin: true, Operators: true}); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(&entry); err != io.EOF {
		t.Fatal("expected stream to close after role loss", err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("missing stream stop")
	}
	if session.diagnostics.Load() != nil {
		t.Fatal("stream slot retained")
	}
}

func TestDiagnosticsRejectForgery(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "agent")
	session := s.sessions["agent"]
	m := protocol.Diagnostics{Protocol: protocol.Version, AgentID: "agent", SessionID: session.id, StreamID: strings.Repeat("a", 32), Sequence: 1, Action: "ready", Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	for _, attack := range []string{"bad key", "wrong unit", "too many", "stale", "wrong session"} {
		v := m
		key := session.keys[keyderivation.TransportDiagnostics]
		switch attack {
		case "bad key":
			key = session.keys[keyderivation.TransportDisplay]
		case "wrong unit":
			v.Action = "entries"
			v.Entries = []protocol.LogEntry{{Time: 1, Service: "sshd", Level: "info", Message: "secret"}}
		case "too many":
			v.Action = "entries"
			v.Entries = make([]protocol.LogEntry, protocol.MaxDiagnosticBatch+1)
		case "stale":
			v.Timestamp = time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339Nano)
		case "wrong session":
			v.SessionID = "other"
		}
		v.Signature, _ = protocol.SignDiagnostics(v, key)
		b, _ := json.Marshal(v)
		if s.handleDiagnosticFrame("agent", b) == nil || session.lastReceived != 0 {
			t.Fatal("accepted", attack)
		}
	}
}
