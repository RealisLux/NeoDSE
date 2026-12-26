// File purpose: Checks stateless Weston requests and restart loop prevention.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/settings"
)

func TestOutputReconciliation(t *testing.T) {
	a, _ := newSessionAgent(t)
	a.outputDir = t.TempDir()
	dir := t.TempDir()
	a.config.Agent.UISocket = filepath.Join(dir, "ui.sock")
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "weston.ini."+name), []byte(value), 0640); err != nil {
			t.Fatal(err)
		}
	}
	write("active", "1 normal\n")
	v := settings.Defaults()
	apply := func(scale float64, transform string) {
		v.WestonScale, v.WestonTransform = scale, transform
		a.live.Store(&liveSettings{snapshot: settings.Snapshot{Values: v}})
	}
	apply(1.3, "normal")
	if a.outputChangeNeeded() || a.stageOutput() || a.outputIssue(v) != "" {
		t.Fatal("fractional change requested a restart")
	}
	apply(2.5, "rotate-90")
	if !a.outputChangeNeeded() || !a.stageOutput() || a.stageOutput() {
		t.Fatal("expected one restart")
	}
	request := filepath.Join(a.outputDir, "request")
	data, err := os.ReadFile(request)
	if err != nil || string(data) != "2 rotate-90\n" {
		t.Fatal(string(data), err)
	}
	if info, err := os.Stat(request); err != nil || info.Mode().Perm() != 0644 {
		t.Fatal(info, err)
	}
	if a.outputIssue(v) == "" {
		t.Fatal("unconfirmed output reported active")
	}
	write("active", string(data))
	apply(2.9, "rotate-90")
	if a.stageOutput() || a.outputIssue(v) != "" {
		t.Fatal("native output unchanged")
	}
	if err := os.Remove(request); err != nil {
		t.Fatal(err)
	}
	if !a.outputChangeNeeded() || a.stageOutput() || a.outputChangeNeeded() {
		t.Fatal("failed to restore lost request without restart")
	}
	write("active", "1 normal\n")
	write("failed", string(data))
	if a.stageOutput() || !strings.Contains(a.outputIssue(v), "failed") {
		t.Fatal("failed output was retried or hidden")
	}
	apply(1, "normal")
	if !a.stageOutput() || a.stageOutput() {
		t.Fatal("expected one restart to clear failure")
	}
	a.outputDir = ""
	apply(3, "rotate-270")
	if a.outputChangeNeeded() || a.outputIssue(v) == "" {
		t.Fatal("standalone agent requested a restart or hid the missing service")
	}
}

func TestOutputScaleReachesRunningRenderer(t *testing.T) {
	a, _ := newSessionAgent(t)
	a.config.Agent.UISocket = filepath.Join(t.TempDir(), "ui.sock")
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: a.config.Agent.UISocket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	snapshot := settings.Snapshot{Values: settings.Defaults()}
	snapshot.Values.Zoom = 1.2
	snapshot.Values.Clock = false
	snapshot.Values.FullscreenClock = true
	snapshot.Values.FullscreenClockInterval = 120
	snapshot.Values.FullscreenClockOffset = 5
	for _, test := range []struct{ scale, factor float64 }{{1, 1}, {1.4, 1.4}, {2.5, 1.25}, {1, 1}} {
		snapshot.Values.WestonScale = test.scale
		done := make(chan struct{})
		go func(s settings.Snapshot) {
			defer close(done)
			a.applySettings(s)
		}(snapshot)
		deadline := time.Now().Add(3 * time.Second)
		if err := socket.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		peer, err := socket.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = peer.SetDeadline(deadline)
		var fields map[string]any
		err = json.NewDecoder(peer).Decode(&fields)
		if err == nil {
			err = json.NewEncoder(peer).Encode(uiResponse{Status: "accepted"})
		}
		_ = peer.Close()
		<-done
		if err != nil || a.settingsSocket == nil || len(fields) != 25 || fields["cmd"] != "settings" || fields["output_factor"] != test.factor || fields["zoom"] != 1.2 {
			t.Fatalf("output scale %g sent %v: %v", test.scale, fields, err)
		}
		if fields["clock"] != false || fields["fullscreen_clock"] != true ||
			fields["fullscreen_clock_interval"] != 120.0 || fields["fullscreen_clock_offset"] != 5.0 ||
			fields["fullscreen_clock_duration"] != 15.0 || fields["fullscreen_clock_seconds"] != true ||
			fields["fullscreen_clock_date"] != false {
			t.Fatalf("unexpected clock settings: %v", fields)
		}
	}
}
