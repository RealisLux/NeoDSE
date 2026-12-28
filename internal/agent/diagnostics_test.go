// File purpose: Exercises journal selection, assignment boundaries and signed diagnostics.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func TestJournalEntry(t *testing.T) {
	for _, tc := range []struct{ unit, priority, text, service, level string }{
		{"neodse-agent", "6", "debug: connect wss://private", "agent", "debug"},
		{"neodse-ui", "4", "render token=private", "gtk", "warning"},
		{"neodse-weston", "6", "failed to load https://private", "weston", "error"},
		{"neodse-agent", "6", "agent online", "agent", "info"},
		{"unrelated", "3", "private", "", ""},
	} {
		line := fmt.Sprintf(`{"_SYSTEMD_UNIT":"%s.service","PRIORITY":"%s","__REALTIME_TIMESTAMP":"123","MESSAGE":"%s"}`, tc.unit, tc.priority, tc.text)
		e, ok := journalEntry([]byte(line))
		if ok != (tc.service != "") || e.Service != tc.service || e.Level != tc.level || strings.Contains(e.Message, "private") || (ok && e.Time != 123) {
			t.Errorf("unexpected entry: %+v", e)
		}
	}
}

func TestJournalAudioFailure(t *testing.T) {
	var diagnostic playerError
	_, _ = diagnostic.Write([]byte("aplay: audio open error: Device or resource busy at /private/device"))
	line := fmt.Sprintf(`{"_SYSTEMD_UNIT":"neodse-agent.service","PRIORITY":"6","__REALTIME_TIMESTAMP":"123","MESSAGE":"2026/12/19 22:53:36 ! Command failed event_id=evt-0123456789abcdef0123456789abcdef command=sound error=sound info: exit status 1%s"}`, diagnostic.reason())
	entry, ok := journalEntry([]byte(line))
	if !ok || entry.Level != "error" || !strings.HasPrefix(entry.Message, "! Command failed") ||
		!strings.Contains(entry.Message, "Device or resource busy") || strings.Contains(entry.Message, "private") {
		t.Fatalf("unexpected audio diagnostic: %+v", entry)
	}
}

func TestDiagnosticsControl(t *testing.T) {
	a, _ := newSessionAgent(t)
	key := a.session.keys[keyderivation.TransportDiagnostics]
	m := protocol.Diagnostics{Protocol: protocol.Version, AgentID: a.config.Agent.ID, SessionID: a.session.id, Sequence: 1, Action: "start", StreamID: strings.Repeat("c", 32), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	m.Signature, _ = protocol.SignDiagnostics(m, key)
	bad := m
	bad.Action = "stop"
	if a.verifyDiagnostics(bad) {
		t.Fatal("accepted modified control")
	}
	bad.Timestamp = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	bad.Signature, _ = protocol.SignDiagnostics(bad, key)
	if a.verifyDiagnostics(bad) || !a.verifyDiagnostics(m) || a.verifyDiagnostics(m) {
		t.Fatal("invalid control freshness or replay handling")
	}
}

func TestDiagnosticsDisabled(t *testing.T) {
	a, _, s := cacheFixture(t, "wss://controller.example:8443")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.diagnostics = &diagnosticStream{id: "active", cancel: cancel, done: ctx.Done()}
	s.Values.DiagnosticsMinutes = 0
	s.Revision = s.Fingerprint()
	a.applySettings(s)
	if ctx.Err() == nil || a.diagnostics != nil {
		t.Fatal("disabling diagnostics retained active reader")
	}
}

func TestDiagnosticsAssignment(t *testing.T) {
	a, dir, s := cacheFixture(t, "wss://controller.example:8443")
	boundary := a.cache.since
	s.Name = "Office"
	s.Revision = s.Fingerprint()
	a.applySettings(s)
	a.restoreCache(dir)
	if boundary <= 0 || boundary != a.cache.since {
		t.Fatal("lost first assignment time")
	}
	if err := a.cache.save("display-02", s); err != nil || a.cache.since <= boundary {
		t.Fatal("did not reset history on reassignment", err)
	}
}

func TestDiagnosticsStream(t *testing.T) {
	a, _ := newSessionAgent(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "journal.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	frames := make(chan protocol.Frame, 4)
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			var frame protocol.Frame
			if wsjson.Read(ctx, ws, &frame) != nil {
				return
			}
			frames <- frame
		}
	}))
	defer host.Close()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(host.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	a.connection.Store(newAgentConnection(t.Context(), ws))
	now := time.Now()
	id := strings.Repeat("a", 32)
	done := make(chan string, 1)
	go func() { done <- a.readDiagnostics(ctx, id, path, now.Add(-2*time.Minute).UnixMicro(), time.Minute) }()
	_ = listener.(*net.UnixListener).SetDeadline(now.Add(4 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintln(conn, "ready"); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []time.Duration{-3 * time.Minute, -90 * time.Second, -time.Second, time.Hour} {
		if err := json.NewEncoder(conn).Encode(protocol.LogEntry{Time: now.Add(offset).UnixMicro(), Service: "gtk", Level: "info", Message: offset.String()}); err != nil {
			t.Fatal(err)
		}
	}
	for i, action := range []string{"ready", "entries"} {
		select {
		case f := <-frames:
			var m protocol.Diagnostics
			if f.Type != "diagnostics" || protocol.Decode(f.Payload, &m) != nil {
				t.Fatal("bad diagnostics frame")
			}
			sig, err := protocol.SignDiagnostics(m, a.session.keys[keyderivation.TransportDiagnostics])
			if err != nil || !protocol.Verify(m.Signature, sig) || m.StreamID != id || m.Action != action || m.Sequence != uint64(i+1) {
				t.Fatalf("bad signed frame: %+v", m)
			}
			if i == 1 && (len(m.Entries) != 1 || m.Entries[0].Message != "-1s") {
				t.Fatalf("bad window: %+v", m.Entries)
			}
		case <-ctx.Done():
			t.Fatal("missing diagnostic frames")
		}
	}
	cancel()
	select {
	case result := <-done:
		if result != "end" {
			t.Fatal(result)
		}
	case <-time.After(time.Second):
		t.Fatal("reader did not stop")
	}
}
