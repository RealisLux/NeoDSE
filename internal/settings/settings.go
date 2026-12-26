// File purpose: Defines validated display settings shared by the agent and controller.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package settings resolves optional overrides into complete runtime snapshots.
package settings

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"

	"github.com/RealisLux/NeoDSE/internal/identity"
)

// Appearance contains the independent renderer settings sent alongside the output factor.
type Appearance struct {
	Grace       int     `json:"disconnect_grace_seconds"`
	Artwork     float64 `json:"artwork_scale"`
	LogoScale   float64 `json:"logo_scale"`
	NameScale   float64 `json:"name_scale"`
	ClockScale  float64 `json:"clock_scale"`
	BannerScale float64 `json:"banner_scale"`
	Zoom        float64 `json:"zoom"`
	Width       int     `json:"border_width"`
	Flash       bool    `json:"border_flash"`
	Animation   bool    `json:"animation"`
	Logo        bool    `json:"logo"`
	Symbol      bool    `json:"alert_symbol"`
	Name        bool    `json:"show_name"`
	Clock       bool    `json:"clock"`
	DeviceInfo  bool    `json:"device_info"`
	Message     bool    `json:"status_message"`
	Overlays    bool    `json:"status_overlays"`

	FullscreenClock         bool `json:"fullscreen_clock"`
	FullscreenClockInterval int  `json:"fullscreen_clock_interval"`
	FullscreenClockOffset   int  `json:"fullscreen_clock_offset"`
	FullscreenClockDuration int  `json:"fullscreen_clock_duration"`
	FullscreenClockSeconds  bool `json:"fullscreen_clock_seconds"`
	FullscreenClockDate     bool `json:"fullscreen_clock_date"`
}

// Values deliberately has no filesystem, executable or network settings.
type Values struct {
	Appearance
	WestonScale        float64 `json:"weston_scale"`
	WestonTransform    string  `json:"weston_transform"`
	LogLevel           string  `json:"log_level"`
	DiagnosticsMinutes int     `json:"diagnostics_retention_minutes"`
	CEC                bool    `json:"cec_enabled"`
	Adapter            string  `json:"cec_adapter"`
	Serial             bool    `json:"serial_enabled"`
	Port               string  `json:"serial_port"`
	Baud               int     `json:"baudrate"`
	Timeout            int     `json:"response_timeout_ms"`
	Info               string  `json:"sound_info"`
	Warning            string  `json:"sound_warning"`
	Critical           string  `json:"sound_critical"`
}

func Defaults() Values {
	return Values{
		WestonScale: 1, WestonTransform: "normal", DiagnosticsMinutes: 60,
		Appearance: Appearance{
			Grace: 5, Artwork: 1, LogoScale: 1, NameScale: 1, ClockScale: 1, BannerScale: 1, Zoom: 1, Width: 6,
			Animation: true, Logo: true, Symbol: true, Name: true, Clock: true,
			FullscreenClockInterval: 60, FullscreenClockDuration: 15, FullscreenClockSeconds: true,
		},
		LogLevel: "info", Adapter: "cec0", Port: "ttyUSB0", Baud: 9600, Timeout: 5000,
		Info: "info", Warning: "warning", Critical: "critical",
	}
}

type Overrides map[string]json.RawMessage

var ErrInvalid = errors.New("invalid display settings")
var adapter = regexp.MustCompile(`^cec[0-9]{1,3}$`)
var port = regexp.MustCompile(`^tty(USB|ACM|S|AMA)[0-9]{1,3}$`)
var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func ValidDevice(id string) bool  { return adapter.MatchString(id) || port.MatchString(id) }
func Custom(id string) bool       { return digest.MatchString(id) }
func (v Values) Sounds() []string { return []string{v.Info, v.Warning, v.Critical} }

// OutputScale splits the requested scale into a positive integral Weston
// multiplier and a residual GTK/WebKit multiplier.
func (v Values) OutputScale() (int, float64) {
	whole := int(v.WestonScale)
	return whole, v.WestonScale / float64(whole)
}

func (v Values) Valid() bool {
	if !slices.Contains([]int{15, 30, 60, 120, 180, 360}, v.FullscreenClockInterval) ||
		v.FullscreenClockOffset < 0 || v.FullscreenClockOffset > 59 ||
		v.FullscreenClockDuration < 1 || v.FullscreenClockDuration > 300 {
		return false
	}
	if !(v.WestonScale >= 1 && v.WestonScale <= 3) || float64(int(v.WestonScale*10))/10 != v.WestonScale {
		return false
	}
	switch v.WestonTransform {
	case "normal", "rotate-90", "rotate-180", "rotate-270":
	default:
		return false
	}
	for _, x := range []float64{v.Artwork, v.LogoScale, v.NameScale, v.ClockScale, v.BannerScale, v.Zoom} {
		if !(x >= 0.5 && x <= 3) {
			return false
		}
	}
	for _, id := range v.Sounds() {
		if !Custom(id) && id != "info" && id != "warning" && id != "critical" {
			return false
		}
	}
	return v.DiagnosticsMinutes >= 0 && v.DiagnosticsMinutes <= 1440 && v.Width >= 1 && v.Width <= 64 && v.Grace >= 0 && v.Grace <= 3600 &&
		(v.LogLevel == "info" || v.LogLevel == "verbose" || v.LogLevel == "debug") &&
		adapter.MatchString(v.Adapter) && port.MatchString(v.Port) && v.Baud >= 1 && v.Baud <= 115200 && v.Timeout >= 100 && v.Timeout <= 60000
}

// Merge distinguishes inheritance (absent) from explicit false and zero.
func Merge(base Values, patch Overrides) (Values, error) {
	if patch == nil {
		return Values{}, ErrInvalid
	}
	b, _ := json.Marshal(base)
	var fields Overrides
	if err := json.Unmarshal(b, &fields); err != nil {
		return Values{}, err
	}
	for key, v := range patch {
		if _, ok := fields[key]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return Values{}, ErrInvalid
		}
	}
	b, err := json.Marshal(patch)
	if err != nil || json.Unmarshal(b, &base) != nil || !base.Valid() {
		return Values{}, ErrInvalid
	}
	return base, nil
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Snapshot is self-contained except for immutable audio bytes fetched by digest.
type Snapshot struct {
	Schema   int            `json:"schema"`
	Revision string         `json:"revision"`
	Name     string         `json:"friendly_name"`
	Values   Values         `json:"values"`
	Sizes    map[string]int `json:"sizes,omitempty"`
}

func (s Snapshot) Fingerprint() string {
	s.Revision = ""
	b, _ := json.Marshal(s)
	return Digest(b)
}
func (s Snapshot) Valid() bool {
	if s.Schema != 1 || !identity.ValidFriendlyName(s.Name) || !s.Values.Valid() || s.Revision != s.Fingerprint() {
		return false
	}
	for _, id := range s.Values.Sounds() {
		if Custom(id) && s.Sizes[id] <= 0 {
			return false
		}
	}
	for id, n := range s.Sizes {
		if !Custom(id) || !slices.Contains(s.Values.Sounds(), id) || n <= 0 || n > MaxWAV {
			return false
		}
	}
	return true
}

// Report is bound to the current authenticated session by the signed heartbeat.
type Report struct {
	Revision string   `json:"revision,omitempty"`
	Applied  string   `json:"applied,omitempty"`
	Issue    string   `json:"issue,omitempty"`
	Devices  []string `json:"devices,omitempty"`
}
