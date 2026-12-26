// File purpose: Exercises offline startup, settings integrity and enrollment cache invalidation.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func cacheFixture(t *testing.T, origin string) (*Agent, string, settings.Snapshot) {
	t.Helper()
	a, _ := newSessionAgent(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := &a.config
	cfg.Transport.URL = origin
	cfg.Agent.PinnedCertificate = "test pin"
	cfg.Agent.TLSKey = filepath.Join(t.TempDir(), "agent.key")
	cfg.Agent.UISocket = filepath.Join(t.TempDir(), "ui.sock")
	key, err := device.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(cfg.Agent.TLSKey, key, 0600); err != nil {
		t.Fatal(err)
	}
	a.restoreCache(dir)
	if a.cache == nil || a.live.Load() != nil {
		t.Fatal("invalid first boot")
	}
	s := *testInitialSettings()
	s.Name = "Lobby"
	s.Values.WestonScale = 2.5
	s.Values.WestonTransform = "rotate-90"
	s.Values.Clock = false
	s.Values.CEC = true
	s.Values.Serial = true
	s.Revision = s.Fingerprint()
	a.applySettings(s)
	if a.cacheFailed.Load() {
		t.Fatal("failed to publish cache")
	}
	return a, dir, s
}

func TestCacheOfflineStartup(t *testing.T) {
	waiting := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(waiting)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)
	original, dir, s := cacheFixture(t, "wss"+server.URL[5:])
	path := filepath.Join(dir, "settings.json")
	first, err := os.Stat(path)
	if err != nil || first.Mode().Perm() != 0600 {
		t.Fatal(first, err)
	}
	a := &Agent{config: original.config, outputDir: t.TempDir()}
	a.config.Agent.ID = ""
	a.restoreCache(dir)
	if a.live.Load() == nil || a.live.Load().snapshot.Revision != s.Revision ||
		a.operational().Agent.FriendlyName != "Lobby" || !a.operational().CEC.Enabled || !a.operational().Serial.Enabled ||
		a.config.Agent.ID != "" || a.sessionID != "" || a.transportConnected.Load() {
		t.Fatal("failed to restore settings without granting access")
	}
	data, err := os.ReadFile(filepath.Join(a.outputDir, "request"))
	if err != nil || string(data) != "2 rotate-90\n" || a.outputChangeNeeded() {
		t.Fatal("unexpected cold boot output", string(data), err)
	}

	socket, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: a.config.Agent.UISocket})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	a.client = server.Client()
	go func() { defer close(done); _ = a.awaitEnrollment(ctx) }()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("controller enrollment attempt did not start")
	}
	for _, want := range []string{"settings", "status"} {
		_ = socket.SetDeadline(time.Now().Add(3 * time.Second))
		peer, err := socket.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = peer.SetDeadline(time.Now().Add(time.Second))
		var fields map[string]any
		err = json.NewDecoder(peer).Decode(&fields)
		if err == nil {
			err = json.NewEncoder(peer).Encode(uiResponse{Status: "accepted"})
		}
		_ = peer.Close()
		if err != nil || fields["cmd"] != want {
			t.Fatal(fields, err)
		}
		if want == "settings" && (fields["clock"] != false || fields["output_factor"] != 1.25) {
			t.Fatal(fields)
		}
		if want == "status" && (fields["agent_name"] != "Lobby" || fields["friendly_name"] != "Lobby" || fields["stage"] != "connecting_control") {
			t.Fatal(fields)
		}
	}
	cancel()
	<-done
	_ = socket.Close()
	if err := a.reconcileEnrollment(protocol.PairingReply{AgentID: original.config.Agent.ID}); err != nil {
		t.Fatal(err)
	}
	a.applySettings(s)
	second, err := os.Stat(path)
	if err != nil || !os.SameFile(first, second) || a.stageOutput() {
		t.Fatal("unchanged welcome rewrote cache or requested restart", err)
	}
	s.Name = "New lobby"
	s.Revision = s.Fingerprint()
	a.applySettings(s)
	restored, err := a.cache.load()
	if err != nil || restored.Name != s.Name {
		t.Fatal("update was not persisted", err)
	}
	if err := a.reconcileEnrollment(protocol.PairingReply{Disabled: true}); err != exitRestartWeston {
		t.Fatalf("expected output reset, got %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("enrollment reset retained settings", err)
	}
}

func TestCacheIntegrity(t *testing.T) {
	for _, kind := range []string{"device", "controller", "trust", "since", "tamper", "broken", "permissions", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			original, dir, _ := cacheFixture(t, "wss://controller.example:8443")
			a := &Agent{config: original.config, outputDir: t.TempDir()}
			a.config.Agent.ID = ""
			path := filepath.Join(dir, "settings.json")
			var err error
			switch kind {
			case "device":
				err = os.WriteFile(a.config.Agent.TLSKey, []byte("another key"), 0600)
			case "controller":
				a.config.Transport.URL = "wss://another.example:8443"
			case "trust":
				a.config.Agent.PinnedCertificate = "different"
			case "since", "tamper":
				data, readErr := os.ReadFile(path)
				var rec cachedDisplay
				if readErr != nil || json.Unmarshal(data, &rec) != nil {
					t.Fatal("read cache", readErr)
				}
				if kind == "since" {
					rec.Since--
				} else {
					rec.Snapshot.Name = "Forged"
					rec.Snapshot.Revision = rec.Snapshot.Fingerprint()
				}
				data, err = json.Marshal(rec)
				if err == nil {
					err = os.WriteFile(path, data, 0600)
				}
			case "broken":
				err = os.WriteFile(path, []byte("{"), 0600)
			case "permissions":
				err = os.Chmod(path, 0644)
			case "symlink":
				err = os.Rename(path, path+".old")
				if err == nil {
					err = os.Symlink(path+".old", path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			a.restoreCache(dir)
			if a.live.Load() != nil || a.cache.agentID != "" {
				t.Fatal("accepted stale or unsafe settings")
			}
			if _, err := os.Stat(filepath.Join(a.outputDir, "request")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("staged untrusted output")
			}
		})
	}
}

func TestCacheAssignedSounds(t *testing.T) {
	wav, err := os.ReadFile("../../assets/sounds/info.wav")
	if err != nil {
		t.Fatal(err)
	}
	id := settings.Digest(wav)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "audio/wav")
		_, _ = w.Write(wav)
	}))
	defer server.Close()
	a, dir, s := cacheFixture(t, "wss"+server.URL[5:])
	a.client = server.Client()
	s.Values.Info = id
	s.Sizes = map[string]int{id: len(wav)}
	s.Revision = s.Fingerprint()
	a.settingsWake = make(chan struct{}, 1)
	a.applySettings(s)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); a.soundWorker(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cache := a.sounds.Load(); cache != nil && cache.clips[id] != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	path := filepath.Join(dir, "sounds", id+".wav")
	b := &Agent{config: a.config}
	b.restoreCache(dir)
	if !bytes.Equal(b.sounds.Load().clips[id], wav) {
		t.Fatal("audio did not survive offline startup")
	}
	if err := os.WriteFile(path, make([]byte, len(wav)), 0600); err != nil {
		t.Fatal(err)
	}
	b.restoreCache(dir)
	if b.sounds.Load().clips[id] != nil || b.live.Load() == nil {
		t.Fatal("corrupt audio accepted or valid settings discarded")
	}
	s.Values.Info = "info"
	s.Sizes = nil
	s.Revision = s.Fingerprint()
	b.applySettings(s)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("obsolete sound retained", err)
	}
}

func TestCacheLocalReadiness(t *testing.T) {
	address := filepath.Join(t.TempDir(), "notify")
	socket, err := net.ListenPacket("unixgram", address)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = socket.SetReadDeadline(time.Now().Add(time.Second))
	if err := notifyLocalReady(address); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 64)
	n, _, err := socket.ReadFrom(data)
	if err != nil || string(data[:n]) != "READY=1" {
		t.Fatal(string(data[:n]), err)
	}
}

func TestCacheControlRejection(t *testing.T) {
	for _, test := range []struct {
		name    string
		reply   protocol.PairingReply
		changed bool
	}{
		{"unavailable", protocol.PairingReply{}, false},
		{"still enrolled", protocol.PairingReply{AgentID: "display-01"}, false},
		{"reassigned", protocol.PairingReply{AgentID: "other"}, true},
		{"removed", protocol.PairingReply{Disabled: true}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _, _ := cacheFixture(t, "wss://controller.example:8443")
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v2/enroll" {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				if test.name == "unavailable" {
					http.Error(w, "busy", http.StatusServiceUnavailable)
					return
				}
				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer ws.CloseNow()
				var req protocol.PairingRequest
				if err := wsjson.Read(r.Context(), ws, &req); err != nil || req.FriendlyName != "" {
					t.Error("bad enrollment check", err)
					return
				}
				if err := wsjson.Write(r.Context(), ws, test.reply); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			a.client = server.Client()
			a.config.Transport.URL = "wss" + server.URL[5:]
			a.config.Agent.FriendlyName = "private"
			for _, cached := range []bool{true, false} {
				if !cached {
					a.cache = nil
				}
				before := a.live.Load()
				err := a.runSession(t.Context())
				if err == nil || errors.Is(err, errEnrollmentChanged) != test.changed {
					t.Fatalf("cached=%v unexpected authorization result: %v", cached, err)
				}
				if a.live.Load() != before {
					t.Fatal("authorization check changed settings before confirmation")
				}
			}
			if test.changed {
				a.discardSettings()
				if a.live.Load() != nil || a.sounds.Load() != nil {
					t.Fatal("lost enrollment retained settings in memory")
				}
			}
		})
	}
}
