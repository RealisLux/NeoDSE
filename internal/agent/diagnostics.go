// File purpose: Relays a bounded on-demand journal stream for one authenticated session.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

type diagnosticStream struct {
	id     string
	cancel context.CancelFunc
	done   <-chan struct{}
}

// The ordered transport loop owns stream changes. Join the old worker before
// allowing another session to install fresh keys.
func (a *Agent) stopDiagnostics(id string) {
	stream := a.diagnostics
	if stream == nil || (id != "" && id != stream.id) {
		return
	}
	stream.cancel()
	<-stream.done
	a.diagnostics = nil
}

func (a *Agent) verifyDiagnostics(m protocol.Diagnostics) bool {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if !a.validInbound(m.Protocol, m.AgentID, m.SessionID, m.Sequence) || len(m.StreamID) != 32 ||
		len(m.Entries) != 0 || (m.Action != "start" && m.Action != "stop") {
		return false
	}
	tag, err := protocol.SignDiagnostics(m, a.sessionKeys[keyderivation.TransportDiagnostics])
	if err != nil || !protocol.Verify(m.Signature, tag) {
		return false
	}
	stamp, err := time.Parse(time.RFC3339Nano, m.Timestamp)
	if err != nil || !replay.Fresh(stamp, time.Now(), wire.MaxClockSkew) {
		return false
	}
	a.lastInboundSequence = m.Sequence
	return true
}

func (a *Agent) handleDiagnostics(m protocol.Diagnostics) error {
	if !a.verifyDiagnostics(m) {
		return errors.New("invalid diagnostics control")
	}
	if m.Action == "stop" {
		a.stopDiagnostics(m.StreamID)
		return nil
	}
	a.stopDiagnostics("")
	current := a.live.Load()
	if current == nil || current.snapshot.Values.DiagnosticsMinutes == 0 {
		return a.sendDiagnostics(m.StreamID, "disabled", nil)
	}
	// Without a persisted assignment boundary expose only this verified session.
	since := time.Now().UnixMicro()
	if a.cache != nil && a.cache.agentID == a.config.Agent.ID && a.cache.since > 0 {
		since = a.cache.since
	}
	history := time.Duration(current.snapshot.Values.DiagnosticsMinutes) * time.Minute
	ctx, cancel := context.WithTimeout(a.ctx, 5*time.Minute)
	done := make(chan struct{})
	stream := &diagnosticStream{id: m.StreamID, cancel: cancel, done: done}
	a.diagnostics = stream
	go func() {
		defer close(done)
		defer cancel()
		result := a.readDiagnostics(ctx, m.StreamID, "/run/neodse-diagnostics.sock", since, history)
		_ = a.sendDiagnostics(m.StreamID, result, nil)
	}()
	return nil
}

func (a *Agent) readDiagnostics(ctx context.Context, id, path string, since int64, history time.Duration) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", path)
	if err != nil {
		return "error"
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() || scanner.Text() != "ready" {
		return "error"
	}
	_ = conn.SetReadDeadline(time.Time{})
	if a.sendDiagnostics(id, "ready", nil) != nil {
		return "end"
	}

	// Backpressure stops at the journal helper. Never allocate an unbounded
	// history or let diagnostics occupy the control connection continuously.
	entries := make(chan protocol.LogEntry, protocol.MaxDiagnosticBatch)
	go func() {
		defer close(entries)
		for scanner.Scan() {
			var e protocol.LogEntry
			if json.Unmarshal(scanner.Bytes(), &e) != nil || !e.Valid() {
				return
			}
			if e.Time < since {
				continue
			}
			select {
			case entries <- e:
			case <-ctx.Done():
				return
			}
		}
	}()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	batch := make([]protocol.LogEntry, 0, protocol.MaxDiagnosticBatch)
	for {
		select {
		case <-ctx.Done():
			return "end"
		case <-tick.C:
		}
		now := time.Now()
		batch = batch[:0]
		ended := false
	drain:
		for range protocol.MaxDiagnosticBatch {
			select {
			case e, ok := <-entries:
				if !ok {
					ended = true
					break drain
				}
				if e.Time >= now.Add(-history).UnixMicro() && e.Time <= now.UnixMicro() {
					batch = append(batch, e)
				}
			default:
				break drain
			}
		}
		if len(batch) > 0 && a.sendDiagnostics(id, "entries", batch) != nil {
			return "end"
		}
		if ended {
			return "error"
		}
	}
}

func (a *Agent) sendDiagnostics(id, action string, entries []protocol.LogEntry) error {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if a.sessionID == "" {
		return net.ErrClosed
	}
	a.nextOutboundSequence++
	m := protocol.Diagnostics{Protocol: protocol.Version, SessionID: a.sessionID, AgentID: a.config.Agent.ID, Sequence: a.nextOutboundSequence,
		StreamID: id, Action: action, Entries: entries, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	sig, err := protocol.SignDiagnostics(m, a.sessionKeys[keyderivation.TransportDiagnostics])
	if err != nil {
		return err
	}
	m.Signature = sig
	return a.send("diagnostics", m)
}
