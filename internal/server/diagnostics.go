// File purpose: Owns a tenant-authorized, request-scoped relay for display journal entries.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/logging"
	"github.com/RealisLux/NeoDSE/internal/protocol"
)

type diagnosticRelay struct {
	id       string
	messages chan protocol.Diagnostics
	cancel   context.CancelFunc
}

func (s *Server) diagnosticStreamRoute(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		writeAPIError(w, http.StatusBadRequest, "diagnostics does not accept parameters or a body")
		return
	}
	agent := r.PathValue("agentId")
	session := s.sessionFor(agent)
	if session == nil || session.tenantID != r.PathValue("tenantId") {
		writeAPIError(w, http.StatusConflict, "display is offline")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	relay := &diagnosticRelay{id: identity.RandomHex(16), messages: make(chan protocol.Diagnostics, 4), cancel: cancel}
	if !session.diagnostics.CompareAndSwap(nil, relay) {
		writeAPIError(w, http.StatusConflict, "another diagnostics viewer is active")
		return
	}
	defer session.diagnostics.CompareAndSwap(relay, nil)
	if err := s.sendDiagnosticControl(agent, session, relay.id, "start"); err != nil {
		writeAPIError(w, http.StatusConflict, "display session changed")
		return
	}
	defer func() { _ = s.sendDiagnosticControl(agent, session, relay.id, "stop") }()
	select {
	case reply := <-relay.messages:
		if reply.Action == "disabled" {
			writeAPIError(w, http.StatusForbidden, "diagnostics disabled in display settings")
			return
		}
		if reply.Action != "ready" {
			writeAPIError(w, http.StatusServiceUnavailable, "display journal unavailable")
			return
		}
	case <-time.After(10 * time.Second):
		writeAPIError(w, http.StatusGatewayTimeout, "diagnostics startup timed out")
		return
	case <-session.done:
		writeAPIError(w, http.StatusConflict, "display disconnected")
		return
	case <-ctx.Done():
		return
	}
	authorized := func() bool {
		authCtx, stop := context.WithTimeout(ctx, storeOperationTimeout)
		defer stop()
		req := r.WithContext(authCtx)
		principal, err := s.authenticateRequest(req)
		if err != nil {
			return false
		}
		principal, err = s.loadTenant(req, principal)
		return err == nil && principal.has(capSystem) && s.sessionFor(agent) == session
	}
	if !authorized() {
		writeAPIError(w, http.StatusForbidden, "diagnostics access revoked")
		return
	}
	response := http.NewResponseController(w)
	if response.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil {
		writeAPIError(w, http.StatusInternalServerError, "streaming unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if response.Flush() != nil {
		return
	}
	encoder := json.NewEncoder(w)
	ticker := time.NewTicker(displayAuthorizationInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-session.done:
			return
		case <-ticker.C:
			if !authorized() {
				return
			}
			if response.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil {
				return
			}
			if _, err := w.Write([]byte("\n")); err != nil {
				return
			}
		case message := <-relay.messages:
			if message.Action != "entries" || ctx.Err() != nil {
				return
			}
			if response.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil {
				return
			}
			for _, entry := range message.Entries {
				if encoder.Encode(entry) != nil {
					return
				}
			}
		}
		if response.Flush() != nil {
			return
		}
	}
}

func (s *Server) sendDiagnosticControl(agent string, session *agentSession, id, action string) error {
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	if s.sessionFor(agent) != session {
		return errors.New("display session changed")
	}
	session.nextSend++
	m := protocol.Diagnostics{Protocol: protocol.Version, AgentID: agent, SessionID: session.id, Sequence: session.nextSend, StreamID: id, Action: action, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	tag, err := protocol.SignDiagnostics(m, session.keys[keyderivation.TransportDiagnostics])
	if err != nil {
		return err
	}
	m.Signature = tag
	return s.sendFrame(agent, session.connectionID, "diagnostics", m)
}

func (s *Server) handleDiagnosticFrame(agent string, payload []byte) error {
	var m protocol.Diagnostics
	if len(payload) > 128<<10 || protocol.Decode(payload, &m) != nil || m.AgentID != agent || m.Protocol != protocol.Version ||
		len(m.StreamID) != 32 || len(m.Entries) > protocol.MaxDiagnosticBatch || (m.Action == "entries") != (len(m.Entries) > 0) {
		return errors.New("invalid diagnostics payload")
	}
	switch m.Action {
	case "ready", "entries", "end", "disabled", "error":
	default:
		return errors.New("invalid diagnostics action")
	}
	session := s.sessionFor(agent)
	if session == nil {
		return errors.New("missing diagnostics session")
	}
	session.receiveMu.Lock()
	defer session.receiveMu.Unlock()
	if err := session.checkSequence("diagnostics", m.SessionID, m.Sequence); err != nil {
		return err
	}
	tag, err := protocol.SignDiagnostics(m, session.keys[keyderivation.TransportDiagnostics])
	if err = checkSignedTimestamp("diagnostics", m.Timestamp, err == nil && protocol.Verify(m.Signature, tag)); err != nil {
		return err
	}
	for i, e := range m.Entries {
		if !e.Valid() {
			return errors.New("invalid diagnostic entry")
		}
		m.Entries[i].Message = logging.DiagnosticMessage(e.Message)
	}
	session.lastReceived = m.Sequence
	relay := session.diagnostics.Load()
	if relay == nil || relay.id != m.StreamID {
		return nil
	}
	select {
	case relay.messages <- m:
	default:
		relay.cancel() // Protect the command channel from a stalled reader.
	}
	return nil
}
