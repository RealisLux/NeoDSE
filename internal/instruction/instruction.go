// File purpose: Defines durable content state and validated proxy targets shared by controllers and agents.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package instruction owns the validated operations that a NeoDSE controller
// may ask a display agent to apply. It deliberately contains no transport,
// persistence, or operating-system behavior.
package instruction

import (
	"errors"
	"fmt"
	"slices"

	"github.com/RealisLux/NeoDSE/internal/destination"
)

// DisplayOperation describes one HDMI-CEC display or audio operation.
type DisplayOperation string

const (
	DisplayOn         DisplayOperation = "on"
	DisplayOff        DisplayOperation = "off"
	DisplayActive     DisplayOperation = "active"
	DisplayMute       DisplayOperation = "mute"
	DisplayVolumeUp   DisplayOperation = "volup"
	DisplayVolumeDown DisplayOperation = "voldown"
)

// Playlist bounds shared by the API, storage, agent and renderer. Every page
// stays loaded for instant rotation, so the page count bounds renderer memory
// and the proxy connections one display holds.
const (
	MaxPlaylistURLs   = 6
	MaxProxyAllowURLs = 128
	// MaxPlaylistStartAt is 2100-01-01T00:00:00Z in Unix seconds.
	MaxPlaylistStartAt = 4102444800
	// A playlist with several pages shows each one for MinPlaylistInterval to
	// MaxPlaylistInterval seconds; a single page never rotates and has no interval.
	MinPlaylistInterval = 5
	MaxPlaylistInterval = 86400
)

// Playlist interval errors are safe to return to API clients.
var (
	ErrSinglePageInterval = errors.New("a single-page playlist has no interval")
	ErrPlaylistInterval   = errors.New("playlists with several pages need an interval of 5-86400 seconds")
)

// ContentMode selects the durable content rendered by the UI.
type ContentMode string

const (
	ContentDefault  ContentMode = "default"
	ContentPlaylist ContentMode = "playlist"
)

// ClockOverlay runs on display-local time, independently of the page rotation.
type ClockOverlay struct {
	IntervalMinutes int  `json:"interval_minutes"`
	OffsetMinutes   int  `json:"offset_minutes"`
	DurationSeconds int  `json:"duration_seconds"`
	ShowSeconds     bool `json:"show_seconds"`
	ShowDate        bool `json:"show_date"`
}

// PlaylistOverlays contains the optional native layers of a playlist.
type PlaylistOverlays struct {
	Clock *ClockOverlay `json:"clock,omitempty"`
}

// ContentState is the complete controller-owned UI instruction.
type ContentState struct {
	Overlays   PlaylistOverlays `json:"overlays,omitzero"`
	Mode       ContentMode      `json:"mode"`
	URLs       []string         `json:"urls,omitempty"`
	Durations  []int            `json:"durations,omitempty"` // Overrides in URL order, zero inherits Interval.
	ProxyAllow []string         `json:"proxy_allow,omitempty"`
	Interval   int              `json:"interval,omitempty"`
	StartAt    int64            `json:"start_at,omitempty"`
}

// DesiredState is the complete durable content instruction reconciled after a reconnect.
type DesiredState struct {
	Content ContentState `json:"content"`
}

// DefaultState returns the safe state assigned when an agent is provisioned.
// HDMI-CEC is intentionally outside desired state, so this resets only the UI.
func DefaultState() DesiredState {
	return DesiredState{
		Content: ContentState{Mode: ContentDefault},
	}
}

// Validate rejects incomplete or internally inconsistent desired state.
func (state DesiredState) Validate() error {
	return state.Content.Validate()
}

// Valid reports whether operation is a supported HDMI-CEC operation.
func (operation DisplayOperation) Valid() bool {
	switch operation {
	case DisplayOn, DisplayOff, DisplayActive, DisplayMute, DisplayVolumeUp, DisplayVolumeDown:
		return true
	default:
		return false
	}
}

// Validate enforces mode-specific content fields and all playlist bounds.
func (content ContentState) Validate() error {
	return content.validate(nil)
}

// ProxyTargets returns the sorted canonical playlist and supporting-resource
// destinations authorized by content. An error means no policy may be installed.
func (content ContentState) ProxyTargets() ([]string, error) {
	unique := make(map[string]struct{})
	if err := content.validate(unique); err != nil {
		return nil, err
	}
	targets := make([]string, 0, len(unique))
	for target := range unique {
		targets = append(targets, target)
	}
	slices.Sort(targets)
	return targets, nil
}

// validate optionally collects canonical origins as it checks the content.
func (content ContentState) validate(targets map[string]struct{}) error {
	switch content.Mode {
	case ContentDefault:
		if len(content.URLs) != 0 || len(content.Durations) != 0 || len(content.ProxyAllow) != 0 || content.Interval != 0 || content.StartAt != 0 || content.Overlays.Clock != nil {
			return errors.New("default content contains playlist fields")
		}
		return nil
	case ContentPlaylist:
		// Validate playlist bounds and origins below.
	default:
		return fmt.Errorf("invalid content mode %q", content.Mode)
	}
	if len(content.URLs) == 0 || len(content.URLs) > MaxPlaylistURLs {
		return fmt.Errorf("playlist must contain 1-%d URLs", MaxPlaylistURLs)
	}
	if len(content.ProxyAllow) > MaxProxyAllowURLs {
		return fmt.Errorf("proxy allow list exceeds %d URLs", MaxProxyAllowURLs)
	}
	if len(content.URLs) == 1 && content.Interval != 0 {
		return ErrSinglePageInterval
	}
	if len(content.URLs) > 1 && (content.Interval < MinPlaylistInterval || content.Interval > MaxPlaylistInterval) {
		return ErrPlaylistInterval
	}
	if content.Durations != nil {
		if len(content.URLs) < 2 || len(content.Durations) != len(content.URLs) {
			return errors.New("durations must match a multi-page playlist")
		}
		for _, seconds := range content.Durations {
			if seconds != 0 && (seconds < MinPlaylistInterval || seconds > MaxPlaylistInterval) {
				return ErrPlaylistInterval
			}
		}
	}
	if clock := content.Overlays.Clock; clock != nil {
		if !slices.Contains([]int{15, 30, 60, 120, 180, 360}, clock.IntervalMinutes) ||
			clock.OffsetMinutes < 0 || clock.OffsetMinutes > 59 ||
			clock.DurationSeconds < 1 || clock.DurationSeconds > 300 {
			return errors.New("invalid playlist clock schedule")
		}
	}
	if content.StartAt < 0 || content.StartAt > MaxPlaylistStartAt {
		return errors.New("playlist start time is outside supported bounds")
	}
	for _, group := range []struct {
		name string
		urls []string
	}{{"playlist", content.URLs}, {"proxy", content.ProxyAllow}} {
		for _, rawURL := range group.urls {
			target, err := destination.FromURL(rawURL)
			if err != nil {
				return fmt.Errorf("invalid %s URL: %w", group.name, err)
			}
			if targets != nil {
				targets[target] = struct{}{}
			}
		}
	}
	return nil
}
