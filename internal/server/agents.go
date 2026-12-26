// File purpose: Projects durable and live agent status through small HTTP handlers.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/store"
)

// healthz reports process liveness without exposing dependency or configuration details.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// listAgents returns durable agents in the selected tenant.
func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFor(r)
	out, err := s.loadAgentStates(r.Context(), p.TenantID)
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// agentResponse is the normalized public projection of internal live agent state.
type agentResponse struct {
	Protocol        int    `json:"protocol"`
	AgentID         string `json:"agent_id"`
	FriendlyName    string `json:"friendly_name,omitempty"`
	Hostname        string `json:"hostname"`
	Version         string `json:"version"`
	Status          string `json:"status"`
	StartedAt       string `json:"started_at"`
	UptimeSeconds   uint64 `json:"uptime_seconds"`
	LastEventID     string `json:"last_event_id"`
	LastSeen        string `json:"last_seen"`
	IsAuthenticated bool   `json:"is_authenticated"`
	Timestamp       string `json:"timestamp"`
}

// newAgentResponse projects durable status and derives liveness from the current session and heartbeat.
func newAgentResponse(record store.AgentStatus, connected bool) agentResponse {
	age := time.Since(record.LastSeen)
	online := connected && !record.LastSeen.IsZero() && age >= 0 && age <= 30*time.Second
	status := "offline"
	if online {
		status = "online"
	}
	return agentResponse{
		AgentID: record.AgentID, FriendlyName: record.FriendlyName, Protocol: record.Protocol,
		Hostname: record.Hostname, Version: record.Version, Status: status, IsAuthenticated: online,
		StartedAt: formatAPIStoredTimestamp(record.StartedAt), UptimeSeconds: record.UptimeSeconds,
		LastEventID: record.LastEventID, LastSeen: formatAPITimestamp(record.LastSeen),
		Timestamp: formatAPIStoredTimestamp(record.ReportedAt),
	}
}

func (s *Server) loadAgentStates(ctx context.Context, tenant string) ([]agentResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, storeOperationTimeout)
	defer cancel()
	records, err := s.store.AgentStatuses(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make([]agentResponse, 0, len(records))
	for _, record := range records {
		// Fleet display uses the same committed credential snapshot as its
		// statuses. Operations still reauthorize at the point of use.
		s.mu.RLock()
		session := s.sessions[record.AgentID]
		s.mu.RUnlock()
		connected := session != nil && session.tenantID == tenant && session.credential == record.Credential &&
			(s.link == nil || s.link.currentRoute(record.AgentID, session.connectionID))
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, newAgentResponse(record, connected))
	}
	return out, nil
}

func (s *Server) getAgentRoute(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), storeOperationTimeout)
	defer cancel()
	id := r.PathValue("agentId")
	record, err := s.store.AgentStatus(ctx, r.PathValue("tenantId"), id)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "agent not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	session := s.authenticatedSession(ctx, id)
	connected := session != nil && session.tenantID == r.PathValue("tenantId")
	if ctx.Err() != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, newAgentResponse(record, connected))
}

// getDisplayStatusRoute returns the last CEC observation reported by the selected agent.
func (s *Server) getDisplayStatusRoute(w http.ResponseWriter, r *http.Request) {
	status, err := s.store.CECStatus(r.Context(), r.PathValue("tenantId"), r.PathValue("agentId"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{"agent_id": r.PathValue("agentId"), "enabled": false, "power_status": "unknown", "output": "", "checked_at": ""})
			return
		}
		writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent_id": status.AgentID, "enabled": status.CECEnabled, "power_status": status.CECPower, "output": status.CECOutput, "checked_at": formatAPIStoredTimestamp(status.CECCheckedAt)})
}

// revokeWebRoute invalidates the durable proxy policy for one agent.
func (s *Server) revokeWebRoute(w http.ResponseWriter, r *http.Request) {
	revoked, err := s.store.RevokeProxyPolicy(r.Context(), r.PathValue("tenantId"), r.PathValue("agentId"))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "could not persist proxy policy revocation")
		return
	}
	if !revoked {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// apiErrorCodes are the machine-readable codes of the public error statuses.
var apiErrorCodes = map[int]string{
	http.StatusBadRequest:            "bad_request",
	http.StatusUnauthorized:          "unauthorized",
	http.StatusForbidden:             "forbidden",
	http.StatusNotFound:              "not_found",
	http.StatusConflict:              "conflict",
	http.StatusRequestEntityTooLarge: "request_too_large",
	http.StatusUnsupportedMediaType:  "unsupported_media_type",
	http.StatusMethodNotAllowed:      "method_not_allowed",
	http.StatusTooManyRequests:       "rate_limited",
	http.StatusInternalServerError:   "internal_error",
	http.StatusServiceUnavailable:    "service_unavailable",
}

// writeAPIError emits the standard public error shape without internal details.
func writeAPIError(w http.ResponseWriter, status int, message string) {
	code := apiErrorCodes[status]
	if code == "" {
		code = "request_failed"
	}
	writeAPIErrorCode(w, status, code, message)
}

// writeAPIErrorCode exposes a stable machine-readable operation failure.
func writeAPIErrorCode(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"code": code, "message": message, "request_id": w.Header().Get("X-Request-ID")})
}

// writeJSON emits one JSON value with a stable content type and explicit status.
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// writeMethodNotAllowed emits a JSON error and the complete deterministic Allow header.
func writeMethodNotAllowed(w http.ResponseWriter, methods ...string) {
	w.Header().Set("Allow", strings.Join(methods, ", "))
	writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
}

// displayInventory exposes enrollment metadata without operational state.
func (s *Server) displayInventory(w http.ResponseWriter, r *http.Request) {
	records, err := s.store.AgentStatuses(r.Context(), r.PathValue("tenantId"))
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	type display struct {
		ID       string `json:"agent_id"`
		Name     string `json:"friendly_name"`
		Hostname string `json:"hostname"`
		Version  string `json:"version"`
	}
	inventory := make([]display, 0, len(records))
	for _, record := range records {
		inventory = append(inventory, display{record.AgentID, record.FriendlyName, record.Hostname, record.Version})
	}
	writeJSON(w, http.StatusOK, inventory)
}

func (s *Server) removeDisplay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("agentId")
	session := s.sessionFor(id)
	if err := s.store.RemoveAgent(r.Context(), r.PathValue("tenantId"), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "display not found")
			return
		}
		writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if session != nil {
		s.resetAgentConnection(id, session)
	}
	w.WriteHeader(http.StatusNoContent)
}
