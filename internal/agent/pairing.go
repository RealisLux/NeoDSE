// File purpose: Resolve the TLS device identity or display an expiring controller pairing code.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/RealisLux/NeoDSE/internal/wsconn"
	"github.com/coder/websocket"
)

func requestEnrollment(ctx context.Context, client *http.Client, cfg Config, version string) (protocol.PairingReply, error) {
	var reply protocol.PairingReply
	ctx, cancel := context.WithTimeout(ctx, transportDialTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.TrimRight(cfg.Transport.URL, "/")+"/v2/enroll", &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return reply, err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(2048)
	req := protocol.PairingRequest{Hostname: hostname(), Version: version, FriendlyName: cfg.Agent.FriendlyName}
	if err = wsconn.WriteJSON(ctx, ws, req); err != nil {
		return reply, err
	}
	kind, raw, err := ws.Read(ctx)
	if err != nil {
		return reply, err
	}
	if kind != websocket.MessageText || protocol.Decode(raw, &reply) != nil || !validEnrollment(reply) {
		return protocol.PairingReply{}, errors.New("invalid enrollment response")
	}
	return reply, nil
}

func validEnrollment(reply protocol.PairingReply) bool {
	if reply.Disabled {
		return reply == (protocol.PairingReply{Disabled: true})
	}
	if reply.AgentID != "" {
		return identity.ValidAgentID(reply.AgentID) && identity.ValidFriendlyName(reply.FriendlyName) && reply.Code == "" && reply.ExpiresAt == 0
	}
	if len(reply.Code) != 8 || reply.FriendlyName != "" || reply.ExpiresAt <= time.Now().Unix() {
		return false
	}
	for _, ch := range reply.Code {
		if !strings.ContainsRune(identity.PairingAlphabet, ch) {
			return false
		}
	}
	return true
}

// Poll more slowly as an unattended display waits. Issuing a replacement code
// does not reset the waiting time or cause a new burst of frequent requests.
func pairingInterval(elapsed time.Duration) time.Duration {
	switch {
	case elapsed < time.Minute:
		return 5 * time.Second
	case elapsed < 5*time.Minute:
		return 15 * time.Second
	case elapsed < 30*time.Minute:
		return 30 * time.Second
	default:
		return time.Minute
	}
}

type enrollmentWait struct {
	started time.Time
	backoff time.Duration
	pending protocol.PairingReply
	socket  os.FileInfo
}

// next schedules the next short-lived request. A controller outage cannot
// extend a code's lifetime or erase a code which can still be approved.
func (w *enrollmentWait) next(now time.Time, reply protocol.PairingReply, failed bool) time.Duration {
	previous := w.pending
	var delay time.Duration
	if failed {
		w.backoff = min(2*time.Minute, max(2*time.Second, 2*w.backoff))
		delay = w.backoff
	} else {
		w.backoff = 0
		w.pending = reply
		if reply.Disabled {
			delay = 5 * time.Minute
		} else {
			if w.started.IsZero() {
				w.started = now
			}
			delay = pairingInterval(now.Sub(w.started))
		}
	}
	// Spread simultaneous starts over a 20% window, respecting the retry cap.
	delay = delay - delay/10 + randomDelay(delay/5)
	if failed {
		delay = min(delay, 2*time.Minute)
	}
	if w.pending.Code != "" {
		remaining := time.Unix(w.pending.ExpiresAt, 0).Sub(now)
		if remaining > 0 {
			delay = min(delay, remaining)
		} else {
			w.pending = protocol.PairingReply{}
		}
	}
	if previous != w.pending {
		w.socket = nil
	}
	return delay
}

func (w *enrollmentWait) show(ctx context.Context, a *Agent) error {
	status := func(stage, message string) error {
		return a.sendUICommandContext(ctx, uiStatusRequest{Command: "status", Stage: stage, Severity: "warning", Message: message})
	}
	switch {
	case a.cache != nil && a.cache.agentID != "":
		return a.sendUICommandContext(ctx, uiStatusRequest{Command: "status", AgentName: a.cache.agentID, FriendlyName: a.operational().Agent.FriendlyName, Stage: "connecting_control", Severity: "info", Message: "Connecting to the control server"})
	case w.pending.Disabled:
		return status("pairing_disabled", "Display enrollment disabled")
	case w.pending.Code != "" && w.pending.ExpiresAt > time.Now().Unix():
		return a.sendUICommandContext(ctx, struct {
			Command   string `json:"cmd"`
			Code      string `json:"code"`
			Hostname  string `json:"hostname"`
			Version   string `json:"version"`
			ExpiresAt int64  `json:"expires_at"`
		}{"pairing", w.pending.Code, hostname(), a.version, w.pending.ExpiresAt})
	case !w.started.IsZero():
		return status("pairing_pending", "Waiting to renew pairing code")
	default:
		// Before the first successful reply even an approved device may be offline.
		return status("enrollment_unavailable", "Cannot verify display enrollment")
	}
}

// Restore the current screen after GTK starts or restarts, without polling
// the controller early. GTK owns the countdown and hides expired codes locally.
func (w *enrollmentWait) wait(ctx context.Context, a *Agent, delay time.Duration) {
	// A stalled local renderer must not delay renewal or approval checks.
	ctx, cancel := context.WithTimeout(ctx, delay)
	defer cancel()
	check := time.NewTicker(time.Second)
	defer check.Stop()
	for ctx.Err() == nil {
		socket, err := os.Stat(a.config.Agent.UISocket)
		if err != nil {
			w.socket = nil
		} else {
			a.refreshSettingsContext(ctx)
			if !sameRendererSocket(w.socket, socket) {
				if w.show(ctx, a) == nil {
					w.socket = socket
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-check.C:
		}
	}
}

// A controller connection attempt can take longer than GTK startup. Continue
// restoring the display during the dial, then join before changing identity.
func (w *enrollmentWait) request(ctx context.Context, a *Agent) (protocol.PairingReply, error) {
	if a.cache != nil && a.cache.agentID != "" {
		local, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.wait(local, a, transportDialTimeout)
		}()
		defer func() { cancel(); <-done }()
	}
	return requestEnrollment(ctx, a.client, a.config, a.version)
}

var errEnrollmentChanged = errors.New("controller no longer recognizes this display")

// A rejected control connection alone does not prove revocation. Ask the
// enrollment endpoint over the trusted device connection before clearing state.
func (a *Agent) enrollmentChanged(ctx context.Context) bool {
	cfg := a.config
	cfg.Agent.FriendlyName = ""
	reply, err := requestEnrollment(ctx, a.client, cfg, a.version)
	return err == nil && reply.AgentID != a.config.Agent.ID
}

// Publish defaults before pruning so an in-flight download for the previous
// assignment cannot repopulate the disk cache.
func (a *Agent) discardSettings() bool {
	a.publishSettings(settings.Snapshot{Values: settings.Defaults()}, false)
	if a.cache != nil {
		if err := a.cache.clear(); err != nil {
			a.infof("! Cannot remove previous display settings: %v", err)
		}
	}
	a.sounds.Store(nil)
	if a.stageOutput() {
		return true
	}
	a.refreshSettings()
	a.live.Store(nil)
	return false
}

// Only a definitive controller response can invalidate an enrollment during
// an outage. Never carry one display's presentation into a new pairing.
func (a *Agent) reconcileEnrollment(reply protocol.PairingReply) error {
	if a.cache != nil && a.cache.agentID != "" && a.cache.agentID != reply.AgentID && a.discardSettings() {
		return exitRestartWeston
	}
	if reply.AgentID != "" {
		a.config.Agent.ID = reply.AgentID
		a.config.Agent.FriendlyName = reply.FriendlyName
		if old := a.live.Load(); old != nil {
			// Rebuild the restored runtime config with the verified ID.
			a.publishSettings(old.snapshot, false)
		}
	}
	return nil
}

// awaitEnrollment runs before starting proxy, command, capture and hardware
// workers. A lost response or a reboot requires only another proof of key ownership.
func (a *Agent) awaitEnrollment(ctx context.Context) error {
	var w enrollmentWait
	for ctx.Err() == nil {
		reply, err := w.request(ctx, a)
		if err == nil {
			if err := a.reconcileEnrollment(reply); err != nil {
				return err
			}
			if reply.AgentID != "" {
				return nil
			}
		} else if ctx.Err() == nil {
			a.infof("! Enrollment status unavailable, retrying")
		}
		delay := w.next(time.Now(), reply, err != nil)
		w.wait(ctx, a, delay)
	}
	return ctx.Err()
}
