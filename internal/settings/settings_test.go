// File purpose: Checks typed inheritance, device selection and the integrity of sound assignments.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package settings

import (
	"encoding/json"
	"testing"
)

func TestOverrides(t *testing.T) {
	defaults := Defaults()
	if defaults.DiagnosticsMinutes != 60 {
		t.Fatal("unexpected diagnostics default")
	}
	for _, limit := range []int{0, 1440, -1, 1441} {
		v := defaults
		v.DiagnosticsMinutes = limit
		if v.Valid() != (limit >= 0 && limit <= 1440) {
			t.Errorf("unexpected validation at %d minutes", limit)
		}
	}
	v, err := Merge(defaults, Overrides{"clock": json.RawMessage("false"), "disconnect_grace_seconds": json.RawMessage("0")})
	if err != nil || v.Clock || v.Grace != 0 || v.Width != defaults.Width {
		t.Fatal("explicit overrides lost", err)
	}
	for _, p := range []Overrides{
		nil,
		{"Clock": json.RawMessage("true")},
		{"zoom": json.RawMessage("null")},
		{"zoom": json.RawMessage("3.01")},
		{"sound_critical": json.RawMessage(`"/tmp/sound.wav"`)},
		{"serial_port": json.RawMessage(`"../ttyUSB0"`)},
		{"response_timeout_ms": json.RawMessage("99")},
	} {
		if _, err := Merge(defaults, p); err == nil {
			t.Fatalf("invalid patch accepted: %v", p)
		}
	}
	if !ValidDevice("ttyACM12") || !ValidDevice("cec0") || ValidDevice("tty") || ValidDevice("/dev/ttyS1") {
		t.Fatal("unexpected hardware allowlist")
	}
}

func TestFullscreenClock(t *testing.T) {
	v := Defaults()
	if v.FullscreenClock || v.FullscreenClockInterval != 60 || v.FullscreenClockOffset != 0 ||
		v.FullscreenClockDuration != 15 || !v.FullscreenClockSeconds || v.FullscreenClockDate {
		t.Fatal("unexpected full-screen clock defaults")
	}
	v.FullscreenClock = true
	v.Clock = false
	v.FullscreenClockOffset = 59
	v.FullscreenClockDuration = 300
	for _, interval := range []int{15, 30, 60, 120, 180, 360} {
		v.FullscreenClockInterval = interval
		if !v.Valid() {
			t.Fatalf("rejected interval %d", interval)
		}
	}
	for _, patch := range []Overrides{
		{"fullscreen_clock_interval": json.RawMessage("0")},
		{"fullscreen_clock_interval": json.RawMessage("45")},
		{"fullscreen_clock_offset": json.RawMessage("-1")},
		{"fullscreen_clock_offset": json.RawMessage("60")},
		{"fullscreen_clock_duration": json.RawMessage("0")},
		{"fullscreen_clock_duration": json.RawMessage("301")},
	} {
		if _, err := Merge(v, patch); err == nil {
			t.Errorf("accepted invalid clock settings %v", patch)
		}
	}
}

func TestSnapshotBindsAssignedSounds(t *testing.T) {
	clip := Digest([]byte("bell"))
	s := Snapshot{Schema: 1, Name: "Lobby", Values: Defaults()}
	s.Values.Info, s.Values.Warning = clip, clip
	for _, sizes := range []map[string]int{
		nil,
		{clip: 0},
		{clip: MaxWAV + 1},
		{clip: 100, Digest([]byte("unused")): 200},
		{clip: 100, "info": 10},
	} {
		s.Sizes = sizes
		s.Revision = s.Fingerprint()
		if s.Valid() {
			t.Fatalf("invalid assignment accepted: %v", sizes)
		}
	}
	s.Sizes = map[string]int{clip: MaxWAV}
	s.Revision = s.Fingerprint()
	if !s.Valid() {
		t.Fatal("one clip should be usable across severities")
	}
	s.Sizes[clip]--
	if s.Valid() {
		t.Fatal("changed size accepted under old revision")
	}
}

func TestOutputScale(t *testing.T) {
	v := Defaults()
	for i := 10; i <= 30; i++ {
		v.WestonScale = float64(i) / 10
		whole, factor := v.OutputScale()
		if !v.Valid() || whole != i/10 || factor*float64(whole) != v.WestonScale {
			t.Fatalf("scale %g got Weston %d and renderer %g", v.WestonScale, whole, factor)
		}
	}
	for _, invalid := range []float64{-0.1, 0, 0.1, 0.9, 1.01, 2.999, 3.1} {
		v.WestonScale = invalid
		if v.Valid() {
			t.Errorf("accepted scale %g", invalid)
		}
	}
}
