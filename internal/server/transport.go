// File purpose: Maintains controller transport connectivity and authenticated per-agent sessions.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
)

const helloReplayPerAgent = 128

// handleHello authenticates a fresh handshake and installs its purpose-separated session keys.
func (s *Server) handleHello(agentID, connectionID string, payload, channelKey, handshakeKey []byte, fingerprint string) error {
	s.mu.RLock()
	installed := s.sessions[agentID] != nil
	s.mu.RUnlock()
	if installed {
		return errors.New("hello cannot replace an active session")
	}
	var hello protocol.Hello
	if err := protocol.Decode(payload, &hello); err != nil {
		return errors.New("malformed hello message")
	}
	if hello.Protocol != protocol.Version {
		return fmt.Errorf("unsupported agent protocol version %d", hello.Protocol)
	}
	if hello.AgentID != agentID || len(hello.Version) == 0 || len(hello.Version) > 128 || !validHexBytes(hello.ClientNonce, 32) {
		return errors.New("invalid hello identity or fields")
	}
	expected, err := protocol.SignHello(hello, handshakeKey)
	timestamp, timestampErr := time.Parse(time.RFC3339Nano, hello.Timestamp)
	if err != nil || timestampErr != nil {
		return errors.New("invalid hello timestamp or signature encoding")
	}
	if !protocol.Verify(hello.Signature, expected) {
		return errors.New("hello authentication failed for this TLS connection")
	}
	if err := s.helloReplay.AcceptScoped(agentID, hello.ClientNonce, timestamp, time.Now().UTC(), helloReplayPerAgent); err != nil {
		return fmt.Errorf("hello freshness or replay check failed: %w", err)
	}
	serverNonce := identity.RandomHex(32)
	sessionID := identity.RandomHex(16)
	keys, err := keyderivation.DeriveSessionKeys(channelKey, agentID, hello.ClientNonce, serverNonce)
	if err != nil {
		return fmt.Errorf("derive session keys: %w", err)
	}
	ctx, cancel := boundedStoreContext()
	defer cancel()
	current, tenant, err := s.store.AgentIdentity(ctx, agentID)
	if err != nil || current != fingerprint {
		return errors.New("agent enrollment changed")
	}
	session := &agentSession{tenantID: tenant, id: sessionID, connectionID: connectionID, credential: fingerprint, done: make(chan struct{}), keys: keys}
	cfg, err := s.store.Settings(ctx, tenant, agentID)
	if err != nil {
		return fmt.Errorf("load display settings: %w", err)
	}
	session.settingsSent = cfg.Revision
	welcome := protocol.Welcome{Settings: &cfg.Snapshot, Protocol: protocol.Version, AgentID: agentID, ClientNonce: hello.ClientNonce, ServerNonce: serverNonce, SessionID: sessionID, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	welcome.Signature, err = protocol.SignWelcome(welcome, handshakeKey)
	if err != nil {
		return fmt.Errorf("sign welcome message: %w", err)
	}
	if err := s.sendFrame(agentID, connectionID, "welcome", welcome); err != nil {
		return fmt.Errorf("deliver welcome message: %w", err)
	}
	s.mu.Lock()
	if s.link != nil && !s.link.currentRoute(agentID, connectionID) {
		s.mu.Unlock()
		return errors.New("transport connection changed during handshake")
	}
	s.sessions[agentID] = session
	s.mu.Unlock()
	// Catch edits committed while the welcome was being sent.
	s.queueSettings(tenant, agentID)
	if err := s.sendDesiredState(agentID); err != nil {
		s.clearSession(agentID, session)
		return fmt.Errorf("reconcile authoritative state: %w", err)
	}
	s.rejectPendingDeliveries(tenant, agentID)
	return nil
}

// rejectAgentFrame logs a non-secret cause, removes authority, and closes the agent connection.
func (s *Server) rejectAgentFrame(agentID, connectionID, reason string) {
	log.Printf("! Agent session rejected agent=%s reason=%s", agentID, reason)
	s.clearRouteSession(agentID, connectionID)
	if s.link != nil {
		_ = s.link.disconnect(agentID, connectionID)
	}
}

// sendFrame serializes one typed value into an opaque transport frame.
func (s *Server) sendFrame(agentID, connectionID, kind string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	frame := protocol.Frame{Type: kind, Payload: b}
	if s.sendOverride != nil {
		return s.sendOverride(agentID, frame)
	}
	return s.link.send(agentID, connectionID, frame)
}

func (s *Server) clearRouteSession(agentID, connectionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[agentID]; session != nil && session.connectionID == connectionID {
		s.removeSessionLocked(agentID)
	}
}

// clearSession removes a session only when it is still the caller's expected instance.
func (s *Server) clearSession(agentID string, expected *agentSession) {
	s.mu.Lock()
	if s.sessions[agentID] == expected {
		s.removeSessionLocked(agentID)
	}
	s.mu.Unlock()
}

// removeSessionLocked revokes authority and releases its viewer slot atomically.
func (s *Server) removeSessionLocked(agentID string) {
	if sess := s.sessions[agentID]; sess != nil && sess.done != nil {
		close(sess.done)
	}
	delete(s.sessions, agentID)
	if relay := s.displayRelays[agentID]; relay != nil {
		delete(s.displayRelays, agentID)
		relay.close()
	}
}

// resetAgentConnection clears local authority and requests remote disconnection.
func (s *Server) resetAgentConnection(agentID string, expected *agentSession) {
	s.clearSession(agentID, expected)
	if s.link != nil {
		_ = s.link.disconnect(agentID, expected.connectionID)
	}
}

// sessionFor accepts only a session whose handshake credential remains current.
func (s *Server) sessionFor(agentID string) *agentSession {
	ctx, cancel := boundedStoreContext()
	defer cancel()
	return s.authenticatedSession(ctx, agentID)
}

// authenticatedSession revalidates persistent credentials before returning a live session.
func (s *Server) authenticatedSession(ctx context.Context, agentID string) *agentSession {
	s.mu.RLock()
	session := s.sessions[agentID]
	s.mu.RUnlock()
	if session == nil || (s.link != nil && !s.link.currentRoute(agentID, session.connectionID)) {
		return nil
	}
	if s.store == nil {
		s.clearSession(agentID, session)
		return nil
	}
	current, tenant, lookupErr := s.store.AgentIdentity(ctx, agentID)
	// A cancelled caller cannot establish authority, but its request lifetime
	// must not revoke an unrelated agent connection or another viewer's relay.
	// The next call still checks SQLite before using the retained session.
	if errors.Is(lookupErr, context.Canceled) || errors.Is(lookupErr, context.DeadlineExceeded) {
		return nil
	}
	if lookupErr != nil || current != session.credential || tenant != session.tenantID {
		s.clearSession(agentID, session)
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.sessions[agentID] != session {
		return nil
	}
	return session
}
