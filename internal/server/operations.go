// File purpose: Serves desired state, readiness, security logging, and request identity support.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/store"
)

type requestIDContextKey struct{}

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)

// requestIDMiddleware validates or creates one request identifier and echoes it on the response.
func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if !requestIDPattern.MatchString(id) {
			id = identity.RandomHex(16)
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDContextKey{}, id)))
	})
}

// getAgentStateRoute returns the complete SQLite-authoritative state projection.
func (s *Server) getAgentStateRoute(w http.ResponseWriter, r *http.Request) {
	record, err := s.store.DesiredState(r.Context(), r.PathValue("tenantId"), r.PathValue("agentId"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "desired state not found")
		} else {
			writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		}
		return
	}
	response := struct {
		AgentID    string                   `json:"agent_id"`
		Generation string                   `json:"generation"`
		Revision   uint64                   `json:"revision"`
		UpdatedAt  string                   `json:"updated_at"`
		Content    instruction.ContentState `json:"content"`
	}{
		AgentID: record.AgentID, Generation: record.Generation, Revision: record.Revision,
		UpdatedAt: formatAPITimestamp(record.UpdatedAt), Content: record.State.Content,
	}
	writeJSON(w, http.StatusOK, response)
}

// systemStatusHandler reports authenticated controller database readiness.
func (s *Server) systemStatusHandler(w http.ResponseWriter, r *http.Request) {
	databaseReady := s.store != nil && s.store.Ping(r.Context()) == nil
	status := "ready"
	if !databaseReady {
		status = "degraded"
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "database": databaseReady})
}

// Requests without a valid token are audited at most once per source address
// per interval. The next record reports how many were suppressed, so a client
// without credentials cannot flood the journal while denials stay visible.
// Expired windows are evicted only when the table is full, so a pending count
// survives requests from other sources.
const (
	unauthenticatedAuditInterval = time.Minute
	unauthenticatedAuditSources  = 1024
)

// auditWindow counts unauthenticated requests from one source since its last record.
type auditWindow struct {
	logged     time.Time
	suppressed int
}

// logUnauthenticatedOutcome audits a request without a valid token, subject to
// the per-source rate limit.
func (s *Server) logUnauthenticatedOutcome(r *http.Request, status int) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	now := s.now()
	s.auditMu.Lock()
	window, tracked := s.authFailures[host]
	if tracked && now.Sub(window.logged) < unauthenticatedAuditInterval {
		window.suppressed++
		s.authFailures[host] = window
		s.auditMu.Unlock()
		return
	}
	if !tracked && len(s.authFailures) >= unauthenticatedAuditSources {
		for source, previous := range s.authFailures {
			if now.Sub(previous.logged) >= unauthenticatedAuditInterval {
				delete(s.authFailures, source)
			}
		}
		if len(s.authFailures) >= unauthenticatedAuditSources {
			s.auditMu.Unlock()
			return
		}
	}
	if s.authFailures == nil {
		s.authFailures = make(map[string]auditWindow)
	}
	s.authFailures[host] = auditWindow{logged: now}
	s.auditMu.Unlock()
	s.logAPIOutcome(r, "unauthenticated", status, "suppressed", window.suppressed)
}

// auditAction only substitutes known operation values into registered route
// templates. Never include raw paths, queries, bodies or arbitrary parameters.
func auditAction(r *http.Request) string {
	action := strings.TrimPrefix(r.Pattern, "/api/v1/")
	op := r.PathValue("operation")
	if op == "reboot" || op == "restart" || op == "shutdown" || instruction.DisplayOperation(op).Valid() {
		action = strings.Replace(action, "{operation}", op, 1)
	}
	if profile := r.PathValue("profile"); instruction.SoundProfile(profile).Valid() {
		action = strings.Replace(action, "{profile}", profile, 1)
	}
	return r.Method + " " + action
}

// logAPIOutcome emits a single redacted record at the default log level.
func (s *Server) logAPIOutcome(r *http.Request, actorID string, status int, extra ...any) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	result := auditResult(status)
	requestID, _ := r.Context().Value(requestIDContextKey{}).(string)
	agentID := r.PathValue("agentId")
	if !identity.ValidAgentID(agentID) {
		agentID = ""
	}
	tenant := r.PathValue("tenantId")
	if !validHexBytes(tenant, 16) {
		tenant = ""
	}
	attributes := []any{"tenant_id", tenant, "actor_id", actorID, "action", auditAction(r), "result", result, "source_address", host, "request_id", requestID, "status", status}
	if agentID != "" {
		attributes = append(attributes, "agent_id", agentID)
	}
	if id := r.PathValue("accountId"); validHexBytes(id, 16) {
		attributes = append(attributes, "account_id", id)
	}
	if id := r.PathValue("soundId"); validHexBytes(id, 32) {
		attributes = append(attributes, "sound_id", id)
	}
	if id := r.PathValue("groupId"); validHexBytes(id, 16) {
		attributes = append(attributes, "group_id", id)
	}
	slog.Info("API audit", append(attributes, extra...)...)
}

// auditResult maps an HTTP status to the stable security audit outcome vocabulary.
func auditResult(status int) string {
	if status >= 500 {
		return "failed"
	}
	if status >= 400 {
		return "denied"
	}
	return "success"
}
