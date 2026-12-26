// File purpose: Admits key-bound device requests and tenant-scoped administrator decisions.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/RealisLux/NeoDSE/internal/wsconn"
	"github.com/coder/websocket"
)

// The global ceiling also bounds the number of distinct source addresses retained.
type pairingLimiter struct {
	mu      sync.Mutex
	until   time.Time
	total   int
	sources map[string]int
}

func (l *pairingLimiter) allow(remote string, now time.Time, perSource, global int) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.until) {
		l.until = now.Add(time.Minute)
		l.total = 0
		l.sources = make(map[string]int)
	}
	if l.total >= global || l.sources[host] >= perSource {
		return false
	}
	l.total++
	l.sources[host]++
	return true
}

// enrollDevice never accepts an ID, tenant, code or public key from the payload.
// A device can check only the enrollment attached to its TLS client key.
func (s *Server) enrollDevice(w http.ResponseWriter, r *http.Request) {
	select {
	case s.link.pending <- struct{}{}:
		defer func() { <-s.link.pending }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	key, ok := deviceKey(r)
	if !ok {
		http.Error(w, "invalid device identity", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	// Recovery of an approved identity must still work when new requests
	// exhaust the pairing budget, including displays sharing a NAT address.
	id, name, err := s.store.Enrollment(ctx, key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if id == "" && !s.pairingRequests.allow(r.RemoteAddr, s.now(), 600, 6000) {
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(2048)
	kind, raw, err := ws.Read(ctx)
	var req protocol.PairingRequest
	if err != nil || kind != websocket.MessageText || protocol.Decode(raw, &req) != nil {
		return
	}
	if !validPairingText(req.Hostname, 255) || !validPairingText(req.Version, 128) || !identity.ValidFriendlyName(req.FriendlyName) {
		return
	}

	var reply protocol.PairingReply
	switch {
	case id != "":
		reply.AgentID, reply.FriendlyName = id, name
	case s.config.Server.DisablePairing:
		reply.Disabled = true
	default:
		code, request, err := s.store.RequestPairing(ctx, key, store.Pairing{Hostname: req.Hostname, Version: req.Version, FriendlyName: req.FriendlyName}, s.now())
		if err != nil {
			return
		}
		reply.Code, reply.ExpiresAt = code, request.ExpiresAt
	}
	_ = wsconn.WriteJSON(ctx, ws, reply)
}

func validPairingText(value string, limit int) bool {
	return len(value) <= limit && strings.TrimSpace(value) != "" && strings.IndexFunc(value, unicode.IsControl) < 0
}

func pairingCode(value string) string {
	code := strings.ToUpper(strings.TrimSpace(value))
	if len(code) == 9 && code[4] == '-' {
		code = code[:4] + code[5:]
	}
	if len(code) != 8 {
		return ""
	}
	for _, ch := range code {
		if !strings.ContainsRune(identity.PairingAlphabet, ch) {
			return ""
		}
	}
	return code
}

func (s *Server) allowPairingDecision(w http.ResponseWriter, r *http.Request) bool {
	if s.config.Server.DisablePairing {
		writeAPIError(w, http.StatusForbidden, "enrollment is disabled")
		return false
	}
	if !s.pairingAttempts.allow(r.RemoteAddr, s.now(), 30, 300) {
		writeAPIError(w, http.StatusTooManyRequests, "too many pairing attempts")
		return false
	}
	return true
}

func writePairingError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "pairing expired, already used or unavailable")
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, http.StatusConflict, "device already enrolled or group changed")
	default:
		writeAPIError(w, http.StatusServiceUnavailable, "pairing unavailable")
	}
}

func (s *Server) previewPairing(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Code string `json:"code"`
	}
	if !s.allowPairingDecision(w, r) || !decodeJSONBody(w, r, &input) {
		return
	}
	code := pairingCode(input.Code)
	if code == "" {
		writeAPIError(w, http.StatusBadRequest, "enter an eight-character pairing code")
		return
	}
	pending, err := s.store.PreviewPairing(r.Context(), code, s.now())
	if err != nil {
		writePairingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pending)
}

// approvePairing requires the request ID seen during review so a recycled code
// cannot accidentally authorize a different key.
func (s *Server) approvePairing(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Code           string `json:"code"`
		RequestID      string `json:"request_id"`
		FriendlyName   string `json:"friendly_name"`
		GroupID        string `json:"group_id"`
		GroupRevision  int64  `json:"group_revision"`
		ReplaceAgentID string `json:"replace_agent_id"`
	}
	if !s.allowPairingDecision(w, r) || !decodeJSONBody(w, r, &input) {
		return
	}
	decision := store.Approval{
		TenantID: r.PathValue("tenantId"), Code: pairingCode(input.Code), RequestID: input.RequestID,
		FriendlyName: strings.TrimSpace(input.FriendlyName), AgentID: input.ReplaceAgentID,
	}
	decision.Group = store.Scope{GroupID: input.GroupID, Revision: input.GroupRevision}
	if input.GroupID == "" && input.GroupRevision != 0 || input.GroupID != "" && (!validHexBytes(input.GroupID, 16) || input.GroupRevision <= 0 || input.ReplaceAgentID != "") {
		writeAPIError(w, http.StatusBadRequest, "a group and its revision can only be supplied together for a new display")
		return
	}
	if decision.Code == "" || !validHexBytes(decision.RequestID, 16) || !identity.ValidFriendlyName(decision.FriendlyName) || decision.AgentID != "" && !identity.ValidAgentID(decision.AgentID) {
		writeAPIError(w, http.StatusBadRequest, "invalid pairing approval")
		return
	}
	if err := s.approveDevice(r.Context(), &decision); err != nil {
		writePairingError(w, err)
		return
	}
	if decision.Replace {
		s.authenticatedSession(r.Context(), decision.AgentID)
	}
	auditFields(w, "agent_id", decision.AgentID, "replace", decision.Replace)
	writeJSON(w, http.StatusOK, map[string]string{"agent_id": decision.AgentID, "friendly_name": decision.FriendlyName})
}

func (s *Server) approveDevice(ctx context.Context, decision *store.Approval) error {
	decision.Replace = decision.AgentID != ""
	if !decision.Replace {
		decision.AgentID = identity.RandomHex(16)
	}
	return s.store.ApprovePairing(ctx, *decision, s.now())
}
