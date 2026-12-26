// File purpose: Signs and delivers records only after the concrete store commits their authoritative effects.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
)

var errAgentOffline = errors.New("agent has no authenticated session")

// publishDesiredState signs and sends one complete durable state for the active session.
func (s *Server) publishDesiredState(record store.DesiredRecord, eventID string) error {
	return s.publishDesiredStateWithApply(record, eventID, "")
}

// publishDesiredStateWithApply optionally narrows how an already-running renderer applies the state.
func (s *Server) publishDesiredStateWithApply(record store.DesiredRecord, eventID, apply string) error {
	session := s.sessionFor(record.AgentID)
	if session == nil || session.tenantID != record.TenantID {
		return fmt.Errorf("%w: %s", errAgentOffline, record.AgentID)
	}
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	if s.sessionFor(record.AgentID) != session {
		return errAgentOffline
	}
	ctx, cancel := boundedStoreContext()
	defer cancel()
	latest, err := s.store.DesiredState(ctx, record.TenantID, record.AgentID)
	if err != nil {
		return err
	}
	// A newer commit may replace content while this dispatch waits for the
	// session lock. Its full state must not inherit an older timing-only hint.
	if latest.Generation != record.Generation {
		return store.ErrConflict
	}
	if latest.Revision != record.Revision {
		apply = ""
		// Keep the original publication bound to its requested revision. The
		// latest state gets its own event so acceptance can expire superseded
		// publications and accept the revision that the display actually applied.
		eventID = generateEventID()
		latest, err = s.store.CreateStateEvent(ctx, record.TenantID, eventID, "reconciliation", record.AgentID, time.Now().UTC())
		if err != nil {
			return err
		}
	}
	record = latest
	// Policy stays on the controller; only renderer content crosses this boundary.
	record.State.Content.ProxyAllow = nil
	session.nextSend++
	message := protocol.DesiredState{
		Protocol: protocol.Version, SessionID: session.id, Sequence: session.nextSend,
		EventID: eventID, AgentID: record.AgentID, Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Generation: record.Generation, Revision: record.Revision, Apply: apply, State: record.State,
	}
	signature, err := protocol.SignDesiredState(message, session.keys[keyderivation.TransportCommand])
	if err != nil {
		return err
	}
	message.Signature = signature
	if err := s.sendFrame(record.AgentID, session.connectionID, "desired_state", message); err != nil {
		s.clearSession(record.AgentID, session)
		return err
	}
	s.verbosef("| Desired state sent agent=%s event_id=%s revision=%d", record.AgentID, eventID, record.Revision)
	return nil
}

// A replacement connection never inherits a transient operation. Only
// unclaimed work may be rejected. A write error leaves the claim uncertain.
func (s *Server) deliverToSession(record store.PendingCommand, session *agentSession) {
	if session != nil {
		session.sendMu.Lock()
		defer session.sendMu.Unlock()
	}
	// RecoverDeliveries rejects all unclaimed commands in one update on
	// startup. Avoid a separate database write per target during shutdown.
	if s.stopping() {
		return
	}
	if session != nil && session.tenantID == record.TenantID && s.sessionFor(record.AgentID) == session {
		if err := s.publishCommand(record, session); err != nil {
			log.Printf("! Delivery did not complete agent=%s event_id=%s", record.AgentID, record.EventID)
		}
		return
	}
	ctx, cancel := boundedStoreContext()
	defer cancel()
	if err := s.store.RejectDelivery(ctx, record.TenantID, record.EventID, record.AgentID, "agent offline"); err != nil {
		log.Printf("! Delivery rejection could not be recorded agent=%s event_id=%s", record.AgentID, record.EventID)
	}
}

// publishCommand claims, signs and sends while the captured session is locked.
func (s *Server) publishCommand(record store.PendingCommand, session *agentSession) error {
	ctx, cancel := boundedStoreContext()
	defer cancel()
	now := s.now().UTC()
	if !now.Before(record.ExpiresAt) {
		return s.store.ExpireDeliveries(ctx, now)
	}
	claimed, err := s.store.ClaimDelivery(ctx, record.TenantID, record.EventID, record.AgentID, now)
	if err != nil {
		return err
	}
	if !claimed {
		return store.ErrConflict
	}
	session.nextSend++
	message := protocol.Command{
		Protocol: protocol.Version, SessionID: session.id, Sequence: session.nextSend,
		EventID: record.EventID, AgentID: record.AgentID, Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt: record.ExpiresAt.UTC().Format(time.RFC3339Nano), Command: record.Command,
	}
	signature, err := protocol.SignCommand(message, session.keys[keyderivation.TransportCommand])
	if err != nil {
		return err
	}
	message.Signature = signature
	if err := s.sendFrame(record.AgentID, session.connectionID, "command", message); err != nil {
		s.clearSession(record.AgentID, session)
		return err
	}
	s.verbosef("| Command sent agent=%s event_id=%s type=%s", record.AgentID, record.EventID, record.Command.Type())
	return nil
}
