// File purpose: Checks settings authenticity and audio integrity before application.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/settings"
)

func TestOperationalSettingsDefaultsAndBounds(t *testing.T) {
	a := &Agent{}
	a.config.Agent.FriendlyName = "Lobby"
	s := a.operational()
	if s.Name != "Lobby" || s.Values.LogLevel != "info" || s.Values.CEC || s.Values.Adapter != "cec0" || s.Values.Serial {
		t.Fatalf("unsafe startup settings: %+v", s)
	}
	for rate, valid := range map[int]bool{-1: false, 0: false, 1: true, 9600: true, 115200: true, 115201: false} {
		v := s.Values
		v.Baud = rate
		if v.Valid() != valid {
			t.Errorf("baud rate %d: want valid=%t", rate, valid)
		}
	}
}

func TestSettingsRequireFreshAuthenticatedSnapshot(t *testing.T) {
	a, key := newSessionAgent(t)
	valid := settings.Snapshot{Schema: 1, Values: settings.Defaults(), Name: "Lobby"}
	valid.Revision = valid.Fingerprint()
	m := protocol.Settings{Protocol: protocol.Version, AgentID: a.config.Agent.ID, SessionID: a.session.id, Sequence: 1, Snapshot: valid, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	sign := func(v protocol.Settings) protocol.Settings {
		var err error
		v.Signature, err = protocol.SignSettings(v, key)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	changed := sign(m)
	changed.Snapshot.Name = "Changed"
	changed.Snapshot.Revision = changed.Snapshot.Fingerprint()
	stale := m
	stale.Timestamp = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	invalid := m
	invalid.Snapshot.Values.Port = "../secure"
	invalid.Snapshot.Revision = invalid.Snapshot.Fingerprint()
	wrong := m
	wrong.SessionID = "another-session"
	for _, v := range []protocol.Settings{changed, sign(stale), sign(invalid), sign(wrong)} {
		if a.handleSettings(v) == nil || a.live.Load() != nil || a.session.received != 0 {
			t.Fatal("invalid settings advanced the session")
		}
	}
	// The fixture has session keys but no socket for the status reply.
	if err := a.handleSettings(sign(m)); !errors.Is(err, os.ErrNotExist) || a.operational().Name != "Lobby" {
		t.Fatal("valid update not applied", err)
	}
	applied := a.live.Load()
	if a.handleSettings(sign(m)) == nil || a.live.Load() != applied {
		t.Fatal("replayed settings applied")
	}
}

func TestCustomAudioIntegrity(t *testing.T) {
	wav, err := os.ReadFile("../../assets/sounds/info.wav")
	if err != nil {
		t.Fatal(err)
	}
	id := settings.Digest(wav)
	damaged := bytes.Clone(wav)
	damaged[len(damaged)-1] ^= 1
	for _, tc := range []struct {
		name   string
		body   []byte
		digest string
		mime   string
	}{
		{"valid", wav, id, "audio/wav"},
		{"wrong digest", damaged, id, "audio/wav"},
		{"oversize", append(bytes.Clone(wav), 0), id, "audio/wav"},
		{"truncated", wav[:len(wav)-1], id, "audio/wav"},
		{"invalid format", make([]byte, len(wav)), settings.Digest(make([]byte, len(wav))), "audio/wav"},
		{"wrong media type", wav, id, "text/plain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newSessionAgent(t)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-NeoDSE-Session") != a.session.id || r.URL.Path != "/v2/sounds/display-01/"+tc.digest {
					t.Error("invalid request")
				}
				w.Header().Set("Content-Type", tc.mime)
				_, _ = w.Write(tc.body)
			}))
			defer server.Close()
			a.client = server.Client()
			a.config.Transport.URL = "wss" + strings.TrimPrefix(server.URL, "https")
			got := a.fetchSound(tc.digest, len(wav))
			if tc.name == "valid" {
				if !bytes.Equal(got, wav) {
					t.Fatal("valid data rejected")
				}
			} else if got != nil {
				t.Fatal("invalid data accepted")
			}
		})
	}
}
