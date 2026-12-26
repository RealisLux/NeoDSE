// File purpose: Serves durable event status within the owning tenant.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"errors"
	"net/http"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/store"
)

func generateEventID() string { return "evt-" + identity.RandomHex(16) }

// writeQueuedEvent returns the stable accepted response for committed operations.
func writeQueuedEvent(w http.ResponseWriter, eventID string) {
	auditFields(w, "event_id", eventID)
	writeJSON(w, http.StatusAccepted, map[string]string{"event_id": eventID, "status": "queued"})
}

// eventStateHandler returns one event in the currently authorized tenant.
func (s *Server) eventStateHandler(w http.ResponseWriter, r *http.Request) {
	eventID := r.PathValue("eventId")
	if !validEventID(eventID) {
		writeAPIError(w, http.StatusNotFound, "event not found")
		return
	}
	state, err := s.store.EventAt(r.Context(), r.PathValue("tenantId"), eventID, s.now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "event not found")
		} else {
			writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		}
		return
	}
	if len(state.Targets) == 0 {
		writeAPIError(w, http.StatusNotFound, "event not found")
		return
	}
	writeJSON(w, http.StatusOK, newEventStateResponse(state))
}

// validEventID accepts bounded opaque identifiers, including scheduler occurrences.
func validEventID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.' || character == ':' {
			continue
		}
		return false
	}
	return true
}

type eventStateResponse struct {
	EventID    string            `json:"event_id"`
	Targets    []string          `json:"targets"`
	CreatedAt  string            `json:"created_at"`
	UpdatedAt  string            `json:"updated_at"`
	Receipts   []receiptResponse `json:"receipts"`
	Deliveries []store.Delivery  `json:"deliveries"`
}

type receiptResponse struct {
	AgentID   string `json:"agent_id"`
	Status    string `json:"status"`
	Operation string `json:"operation,omitempty"`
	Error     string `json:"error,omitempty"`
	Details   string `json:"details,omitempty"`
	Value     string `json:"value,omitempty"`
	Timestamp string `json:"timestamp"`
}

// newEventStateResponse converts durable event and receipt times for public output.
func newEventStateResponse(state store.EventState) eventStateResponse {
	response := eventStateResponse{
		EventID: state.EventID, Targets: state.Targets, Deliveries: state.Deliveries,
		CreatedAt: formatAPITimestamp(state.CreatedAt), UpdatedAt: formatAPITimestamp(state.UpdatedAt),
		Receipts: make([]receiptResponse, 0, len(state.Receipts)),
	}
	for _, receipt := range state.Receipts {
		response.Receipts = append(response.Receipts, receiptResponse{
			AgentID: receipt.AgentID, Status: receipt.Status, Operation: receipt.Operation,
			Error: receipt.Error, Details: receipt.Details, Value: receipt.Value, Timestamp: formatAPITimestamp(receipt.Timestamp),
		})
	}
	return response
}
