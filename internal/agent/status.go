// File purpose: Publishes authenticated status, receipts, and frames from volatile agent state.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/wsconn"
	"github.com/coder/websocket"
)

const cecStatusPollInterval = time.Minute

// heartbeat publishes current volatile status at a bounded interval.
func (a *Agent) heartbeat(ctx context.Context) {
	ticker := time.NewTicker(transportPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		a.refreshSettings()
		a.updateControlConnectionStatus()
		a.reconcileRenderer()
		if !a.transportConnected.Load() {
			continue
		}
		if err := a.sendTransportPing(ctx); err != nil {
			a.verbosef("! Transport keepalive failed: %v", err)
			continue
		}
		a.refreshCECStatusIfDue()
		if err := a.sendStatus(); err != nil {
			a.verbosef("! Transport status update failed: %v", err)
		}
		a.probeProxyRelayRecovery()
	}
}

// sendTransportPing keeps an otherwise idle control connection observable from the agent.
func (a *Agent) sendTransportPing(ctx context.Context) error {
	conn := a.connection.Load()
	if conn == nil {
		return os.ErrNotExist
	}
	err := wsconn.Ping(ctx, conn.ws, transportPongTimeout-transportPingInterval)
	if err != nil {
		_ = conn.ws.CloseNow()
	}
	return err
}

// sendStatus signs and sends one status message for the active session.
func (a *Agent) sendStatus() error {
	active, report := a.settingsReport()
	return a.submit(keyderivation.TransportStatus, "", func(msg outbound) error {
		cecPower, cecOutput, cecCheckedAt := a.currentCECStatus()
		st := protocol.Status{
			Protocol: protocol.Version, SessionID: msg.session, Sequence: msg.sequence,
			AgentID: a.config.Agent.ID, FriendlyName: active.Name, Hostname: hostname(),
			Version: a.version, Status: "online", Settings: report, LastEventID: a.currentLastEventID(),
			StartedAt: a.started.UTC().Format(time.RFC3339), UptimeSeconds: uint64(time.Since(a.started).Seconds()),
			CECEnabled: active.Values.CEC, CECPower: cecPower, CECOutput: cecOutput,
			CECCheckedAt: formatCECCheckedAt(cecCheckedAt), Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		}
		sig, err := protocol.SignStatus(st, msg.key)
		if err != nil {
			return err
		}
		st.Signature = sig
		return msg.send("status", st, msg.timeout)
	})
}

// refreshCECStatusIfDue refreshes the local CEC observation at a slower cadence
// than the heartbeat, preventing a hardware timeout from dominating transport work.
func (a *Agent) refreshCECStatusIfDue() {
	if !a.operational().Values.CEC {
		return
	}
	previous, _, checkedAt := a.currentCECStatus()
	if !a.cecProbeDue.Swap(false) && !checkedAt.IsZero() && time.Since(checkedAt) < cecStatusPollInterval {
		return
	}
	power, output, err := a.cecPowerStatus()
	if err != nil {
		a.verbosef("! HDMI-CEC status probe failed device=%s error=%v", "/dev/"+a.operational().Values.Adapter, err)
	} else if checkedAt.IsZero() || power != previous {
		a.verbosef("| HDMI-CEC power status previous=%s current=%s details=%q", previous, power, output)
	} else {
		a.debugf("| HDMI-CEC power status unchanged=%s details=%q", power, output)
	}
	a.rememberCECStatus(power, output)
}

// rememberCECStatus updates the CEC observation included in subsequent heartbeats.
func (a *Agent) rememberCECStatus(power, output string) {
	a.stateMu.Lock()
	a.cecPower = power
	a.cecOutput = output
	a.cecCheckedAt = time.Now().UTC()
	a.stateMu.Unlock()
}

// currentCECStatus reads one consistent CEC observation snapshot.
func (a *Agent) currentCECStatus() (string, string, time.Time) {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	power := a.cecPower
	if power == "" {
		power = "unknown"
	}
	return power, a.cecOutput, a.cecCheckedAt
}

// formatCECCheckedAt serializes an optional CEC observation timestamp.
func formatCECCheckedAt(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

// hostname returns the local hostname or an empty value when lookup fails.
func hostname() string {
	host, _ := os.Hostname()
	return host
}

// currentLastEventID returns the latest volatile event identifier under read ownership.
func (a *Agent) currentLastEventID() string {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	return a.lastEventID
}

// publishCommandReceipt signs and sends a bounded public command outcome.
func (a *Agent) publishCommandReceipt(eventID, status, operation, errorMessage string) {
	a.publishCommandReceiptWithResult(eventID, status, operation, errorMessage, "", "")
}

// publishCommandReceiptWithResult reports delivery failures without changing the command outcome.
func (a *Agent) publishCommandReceiptWithResult(eventID, status, operation, errorMessage, details, value string) {
	if err := a.sendCommandReceipt(eventID, status, operation, errorMessage, details, value); err != nil {
		a.verbosef("! Command receipt failed event_id=%s status=%s operation=%s error=%v", eventID, status, operation, err)
	}
}

// sendCommandReceipt returns delivery errors so power actions can require acceptance.
func (a *Agent) sendCommandReceipt(eventID, status, operation, errorMessage, details, value string) error {
	return a.submit(keyderivation.TransportReceipt, "", func(msg outbound) error {
		r := protocol.Receipt{Protocol: protocol.Version, SessionID: msg.session, Sequence: msg.sequence, EventID: eventID, AgentID: a.config.Agent.ID, Status: status, Operation: operation, Error: boundedDiagnostic(errorMessage, protocol.ReceiptErrorMaxBytes), Details: boundedDiagnostic(details, protocol.ReceiptDetailsMaxBytes), Value: boundedDiagnostic(value, protocol.ReceiptValueMaxBytes), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
		sig, err := protocol.SignReceipt(r, msg.key)
		if err != nil {
			return err
		}
		r.Signature = sig
		return msg.send("receipt", r, msg.timeout)
	})
}

// Only a selected frame gets a sequence. The writer waits for the current
// message boundary, then drains waiting control work ahead of live images.
func newAgentConnection(ctx context.Context, ws *websocket.Conn) *agentConnection {
	c := &agentConnection{ctx: ctx, ws: ws, control: make(chan func() error), preview: make(chan func() error, 1), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		for ctx.Err() == nil {
			var write func() error
			select {
			case write = <-c.control:
			default:
				select {
				case <-ctx.Done():
					return
				case write = <-c.control:
				case write = <-c.preview:
				}
			}
			if write() != nil {
				_ = ws.CloseNow()
				return
			}
		}
	}()
	return c
}

type outbound struct {
	*agentConnection
	session  string
	sequence uint64
	key      []byte
	timeout  time.Duration
}

// Control producers wait for the write result (particularly power receipts).
// Preview capture can replace a waiting JPEG, but never an in-flight message.
func (a *Agent) submit(purpose keyderivation.Purpose, previewID string, send func(outbound) error) error {
	c := a.connection.Load()
	if c == nil {
		return os.ErrNotExist
	}
	write := func() error {
		timeout := transportWriteTimeout
		if previewID != "" {
			a.displayMu.Lock()
			active := a.display.id == previewID && a.display.conn != nil
			a.displayMu.Unlock()
			if !active {
				return nil
			}
			timeout = 3 * time.Second
		}
		a.sessionMu.Lock()
		a.session.sent++
		msg := outbound{c, a.session.id, a.session.sent, a.session.keys[purpose], timeout}
		a.sessionMu.Unlock()
		if msg.session == "" {
			return net.ErrClosed
		}
		return send(msg)
	}
	if previewID != "" {
		// There is one capture producer. Drop the superseded frame, if any.
		select {
		case <-c.preview:
		default:
		}
		select {
		case <-c.done:
			return net.ErrClosed
		case c.preview <- write:
			return nil
		}
	}
	result := make(chan error, 1)
	select {
	case <-c.done:
		return net.ErrClosed
	case c.control <- func() error {
		err := write()
		result <- err
		return err
	}:
		return <-result
	}
}

func (conn *agentConnection) send(kind string, value any, timeout time.Duration) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(conn.ctx, timeout)
	defer cancel()
	return wsconn.WriteJSON(ctx, conn.ws, protocol.Frame{Type: kind, Payload: payload})
}

// boundedDiagnostic keeps peripheral text within the signed wire contract and valid UTF-8.
func boundedDiagnostic(value string, maximum int) string {
	value = strings.ReplaceAll(strings.ToValidUTF8(value, "�"), "\x00", "�")
	if len(value) > maximum {
		value = strings.ToValidUTF8(value[:maximum], "")
	}
	return value
}
