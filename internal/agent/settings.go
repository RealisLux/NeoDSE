// File purpose: Applies authenticated configuration and reconciles GTK and sound assets.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

type liveSettings struct {
	cfg      Config
	snapshot settings.Snapshot
}

type soundCache struct {
	clips map[string][]byte
}

// The bootstrap config is never mutated after pairing. Each published
// operational config is immutable across transport and heartbeat workers.
func (a *Agent) operational() Config {
	if active := a.live.Load(); active != nil {
		return active.cfg
	}
	return a.config
}

func (a *Agent) handleSettings(m protocol.Settings) error {
	a.sessionMu.Lock()
	if !a.validInbound(m.Protocol, m.AgentID, m.SessionID, m.Sequence) {
		a.sessionMu.Unlock()
		return errors.New("invalid settings sequence")
	}
	expected, err := protocol.SignSettings(m, a.sessionKeys[keyderivation.TransportCommand])
	ts, timeErr := time.Parse(time.RFC3339Nano, m.Timestamp)
	if err != nil || !protocol.Verify(m.Signature, expected) || timeErr != nil || !replay.Fresh(ts, time.Now(), wire.MaxClockSkew) {
		a.sessionMu.Unlock()
		return errors.New("unauthenticated or stale settings")
	}
	if !m.Snapshot.Valid() {
		a.sessionMu.Unlock()
		return errors.New("invalid settings snapshot")
	}
	a.lastInboundSequence = m.Sequence
	a.sessionMu.Unlock()
	a.applySettings(m.Snapshot)
	a.updateControlConnectionStatus()
	return a.sendStatus()
}

// applySettings publishes a previously authenticated and validated snapshot.
func (a *Agent) applySettings(s settings.Snapshot) {
	if old := a.live.Load(); old != nil && old.snapshot.Values.DiagnosticsMinutes != s.Values.DiagnosticsMinutes {
		a.stopDiagnostics("")
	}
	a.publishSettings(s, true)
	a.refreshSettings()
}

// Only the authenticated welcome and settings handlers may update the cache.
func (a *Agent) publishSettings(s settings.Snapshot, persist bool) {
	v := s.Values
	next := a.config
	next.Agent.FriendlyName = s.Name
	next.Agent.LogLevel = v.LogLevel
	next.CEC = config.CECSettings{Enabled: v.CEC, Device: "/dev/" + v.Adapter}
	next.Serial = config.SerialSettings{Enabled: v.Serial, Port: "/dev/" + v.Port, Baudrate: v.Baud, ResponseTimeoutMS: v.Timeout}
	a.settingsMu.Lock()
	old := a.live.Load()
	if old == nil || old.snapshot.Values.Appearance != v.Appearance || old.snapshot.Values.WestonScale != v.WestonScale {
		a.settingsSocket = nil
	}
	a.cecMu.Lock()
	if a.operational().CEC != next.CEC {
		if a.cecDevice != nil {
			_ = a.cecDevice.Close()
			a.cecDevice = nil
		}
		a.cecAudioAddressKnown = false
		a.stateMu.Lock()
		a.cecPower, a.cecOutput, a.cecCheckedAt = "", "", time.Time{}
		a.stateMu.Unlock()
	}
	a.live.Store(&liveSettings{cfg: next, snapshot: s})
	a.cecMu.Unlock()
	if persist && a.cache != nil {
		err := a.cache.save(a.config.Agent.ID, s)
		a.cacheFailed.Store(err != nil)
		if err != nil {
			a.infof("! Cannot persist display settings: %v", err)
		}
	}
	a.settingsMu.Unlock()
}

// A socket replacement invalidates GTK settings independently of the playlist.
func (a *Agent) refreshSettings() {
	a.refreshSettingsContext(a.ctx)
}

func (a *Agent) refreshSettingsContext(ctx context.Context) {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	current := a.live.Load()
	if current == nil {
		return
	}
	select {
	case a.settingsWake <- struct{}{}:
	default:
	}
	socket, err := os.Stat(a.config.Agent.UISocket)
	if err != nil {
		a.settingsSocket = nil
		return
	}
	if sameRendererSocket(a.settingsSocket, socket) {
		return
	}
	_, factor := current.snapshot.Values.OutputScale()
	err = a.sendUICommandContext(ctx, struct {
		Command string  `json:"cmd"`
		Scale   float64 `json:"output_factor"`
		settings.Appearance
	}{"settings", factor, current.snapshot.Values.Appearance})
	if err == nil {
		a.settingsSocket = socket
	} else {
		a.settingsSocket = nil
	}
}

func (a *Agent) settingsReport() *settings.Report {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	active := a.live.Load()
	if active == nil {
		return nil
	}
	report := &settings.Report{Revision: active.snapshot.Revision}
	devices, _ := os.ReadDir("/dev")
	for _, d := range devices {
		if len(report.Devices) < 64 && d.Type()&os.ModeCharDevice != 0 && settings.ValidDevice(d.Name()) {
			report.Devices = append(report.Devices, d.Name())
		}
	}
	var issues []string
	if a.cacheFailed.Load() {
		issues = append(issues, "Local configuration cache unavailable")
	}
	if issue := a.outputIssue(active.snapshot.Values); issue != "" {
		issues = append(issues, issue)
	}
	if a.settingsSocket == nil {
		issues = append(issues, "Waiting for GTK")
	}
	v := active.snapshot.Values
	if v.CEC && !slices.Contains(report.Devices, v.Adapter) {
		issues = append(issues, "CEC adapter missing")
	}
	if v.Serial && !slices.Contains(report.Devices, v.Port) {
		issues = append(issues, "Serial device missing")
	}
	cache := a.sounds.Load()
	for key := range active.snapshot.Sizes {
		if cache == nil || cache.clips[key] == nil {
			issues = append(issues, "Using packaged audio until download succeeds")
			break
		}
	}
	report.Issue = strings.Join(issues, ", ")
	if len(issues) == 0 {
		report.Applied = report.Revision
	}
	return report
}

// Downloads never block ordered transport frames or playback. Retain only
// assigned, validated clips and let the heartbeat retry unavailable assets.
func (a *Agent) soundWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.settingsWake:
		}
		current := a.live.Load()
		if current == nil {
			continue
		}
		next := &soundCache{clips: make(map[string][]byte)}
		previous := a.sounds.Load()
		for id, n := range current.snapshot.Sizes {
			if previous != nil && previous.clips[id] != nil {
				next.clips[id] = previous.clips[id]
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(randomDelay(1500 * time.Millisecond)):
			}
			if current != a.live.Load() {
				break
			}
			if data := a.fetchSound(ctx, id, n); data != nil {
				next.clips[id] = data
				// Serialize disk publication with manifest changes and pruning.
				a.settingsMu.Lock()
				if a.cache != nil && current == a.live.Load() {
					if err := a.cache.saveSound(id, data); err != nil {
						a.cacheFailed.Store(true)
						a.infof("! Cannot persist alert sound: %v", err)
					}
				}
				a.settingsMu.Unlock()
			}
		}
		if current == a.live.Load() {
			a.sounds.Store(next)
		}
	}
}

func (a *Agent) fetchSound(ctx context.Context, id string, n int) []byte {
	a.sessionMu.Lock()
	session := a.sessionID
	a.sessionMu.Unlock()
	if session == "" || !settings.Custom(id) || n <= 0 || n > settings.MaxWAV {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	url := "https" + strings.TrimSuffix(strings.TrimPrefix(a.config.Transport.URL, "wss"), "/") + "/v2/sounds/" + a.config.Agent.ID + "/" + id
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-NeoDSE-Session", session)
	resp, err := a.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "audio/wav" {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(n)+1))
	if err != nil || !validClip(id, n, data) {
		return nil
	}
	return data
}
