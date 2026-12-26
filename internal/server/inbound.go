// File purpose: Authenticates and persists agent status and command receipts.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

// checkSequence runs under receiveMu, which stays held until the caller has
// committed the message's effects and advanced lastReceived.
func (session *agentSession) checkSequence(kind, id string, sequence uint64) error {
	if id != session.id {
		return fmt.Errorf("%s session changed", kind)
	}
	if sequence != session.lastReceived+1 {
		return fmt.Errorf("nonconsecutive %s sequence: received=%d expected=%d", kind, sequence, session.lastReceived+1)
	}
	return nil
}

// checkSignedTimestamp rejects unsigned or stale messages without logging their contents.
func checkSignedTimestamp(kind, timestamp string, authenticated bool) error {
	if !authenticated {
		return fmt.Errorf("%s authentication failed", kind)
	}
	ts, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return fmt.Errorf("invalid %s timestamp", kind)
	}
	if !replay.Fresh(ts, time.Now(), wire.MaxClockSkew) {
		return fmt.Errorf("stale %s timestamp", kind)
	}
	return nil
}

// handleStatus authenticates, replay-checks, and persists a status before advancing sequence.
func (s *Server) handleStatus(agentID string, payload []byte) bool {
	var message protocol.Status
	if protocol.Decode(payload, &message) != nil || message.AgentID != agentID || message.Protocol != protocol.Version ||
		!identity.ValidFriendlyName(message.FriendlyName) ||
		len(message.Hostname) == 0 || len(message.Hostname) > 255 || len(message.Version) == 0 || len(message.Version) > 128 ||
		message.Status != "online" || len(message.LastEventID) > 128 || len(message.CECPower) > 32 || len(message.CECOutput) > 768 {
		return false
	}
	if message.CECPower != "" && message.CECPower != "on" && message.CECPower != "standby" && message.CECPower != "transitioning" && message.CECPower != "unknown" {
		return false
	}
	if message.CECCheckedAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, message.CECCheckedAt); err != nil {
			return false
		}
	}
	if _, err := time.Parse(time.RFC3339, message.StartedAt); err != nil {
		return false
	}
	session := s.sessionFor(agentID)
	if session == nil {
		return false
	}
	session.receiveMu.Lock()
	defer session.receiveMu.Unlock()
	if session.checkSequence("status", message.SessionID, message.Sequence) != nil {
		return false
	}
	expected, err := protocol.SignStatus(message, session.keys[keyderivation.TransportStatus])
	if checkSignedTimestamp("status", message.Timestamp, err == nil && protocol.Verify(message.Signature, expected)) != nil {
		return false
	}
	if r := message.Settings; r != nil {
		if len(r.Revision) > 64 || len(r.Applied) > 64 || len(r.Issue) > 256 || len(r.Devices) > 64 {
			return false
		}
		for _, d := range r.Devices {
			if !settings.ValidDevice(d) {
				return false
			}
		}
	}
	storeContext, cancel := boundedStoreContext()
	defer cancel()
	if err := s.store.SaveStatus(storeContext, session.tenantID, message, time.Now().UTC()); err != nil {
		s.resetAgentConnection(agentID, session)
		return false
	}
	if r := message.Settings; r != nil {
		session.report.Store(r)
	}
	session.lastReceived = message.Sequence
	return true
}

// handleReceipt authenticates and persists a command receipt before advancing sequence.
func (s *Server) handleReceipt(agentID string, payload []byte) error {
	var receipt protocol.Receipt
	if protocol.Decode(payload, &receipt) != nil {
		return errors.New("malformed receipt message")
	}
	if receipt.AgentID != agentID || receipt.Protocol != protocol.Version || !validReceiptStatus(receipt.Status) ||
		len(receipt.EventID) == 0 || len(receipt.EventID) > 128 || len(receipt.Operation) > 32 || len(receipt.Error) > protocol.ReceiptErrorMaxBytes || len(receipt.Details) > protocol.ReceiptDetailsMaxBytes || len(receipt.Value) > protocol.ReceiptValueMaxBytes {
		return errors.New("invalid receipt identity or field bounds")
	}
	session := s.sessionFor(agentID)
	if session == nil {
		return errors.New("agent session unavailable")
	}
	session.receiveMu.Lock()
	defer session.receiveMu.Unlock()
	if err := session.checkSequence("receipt", receipt.SessionID, receipt.Sequence); err != nil {
		return err
	}
	expected, err := protocol.SignReceipt(receipt, session.keys[keyderivation.TransportReceipt])
	if err := checkSignedTimestamp("receipt", receipt.Timestamp, err == nil && protocol.Verify(receipt.Signature, expected)); err != nil {
		return err
	}
	recorded, err := s.recordCommandReceipt(session.tenantID, receipt)
	if err != nil {
		s.resetAgentConnection(agentID, session)
		// Store errors can contain agent-controlled fields. Log only the cause
		// category, never the receipt contents or the underlying error text.
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return errors.New("receipt persistence deadline exceeded")
		case errors.Is(err, context.Canceled):
			return errors.New("receipt persistence cancelled")
		case errors.Is(err, store.ErrNotFound):
			return errors.New("receipt event target unavailable")
		case errors.Is(err, store.ErrInvalidState):
			return errors.New("invalid receipt persistence fields")
		default:
			return errors.New("receipt persistence failed")
		}
	}
	session.lastReceived = receipt.Sequence
	if recorded && receipt.Operation == "restart" && (receipt.Status == "completed" || receipt.Status == "failed") {
		// The UI socket changes during restart. Reconcile authoritative content
		// after recording the final outcome, while this session remains live.
		if err := s.sendDesiredState(agentID); err != nil {
			s.verbosef("! Restart reconciliation could not be sent agent=%s: %v", agentID, err)
		}
	}
	return nil
}

// validReceiptStatus accepts only the documented finite command lifecycle states.
func validReceiptStatus(value string) bool {
	switch value {
	case "received", "accepted", "completed", "failed", "expired", "unsupported":
		return true
	}
	return false
}

// recordCommandReceipt commits an authenticated receipt through the store.
func (s *Server) recordCommandReceipt(tenant string, receipt protocol.Receipt) (bool, error) {
	if s.store == nil {
		return false, store.ErrUnavailable
	}
	reportedAt, err := time.Parse(time.RFC3339Nano, receipt.Timestamp)
	if err != nil {
		return false, err
	}
	value := store.Receipt{AgentID: receipt.AgentID, Status: receipt.Status, Operation: receipt.Operation, Error: receipt.Error, Details: receipt.Details, Value: receipt.Value, Timestamp: reportedAt}
	storeContext, cancel := boundedStoreContext()
	defer cancel()
	return s.store.SaveReceipt(storeContext, tenant, receipt.EventID, value)
}
