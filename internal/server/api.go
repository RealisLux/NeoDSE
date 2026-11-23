// File purpose: Authenticates service accounts and enforces role and agent scope authorization.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/store"
)

// Role identifies one coarse-grained service-account authorization role.
type Role string

const (
	RoleViewer         Role = "viewer"
	RoleContentManager Role = "content_manager"
	RoleAlertOperator  Role = "alert_operator"
	RoleCECManager     Role = "cec_manager"
	RoleSystemOperator Role = "system_operator"
	RoleAdministrator  Role = "administrator"
)

type capability string

const (
	capView     capability = "view"
	capContent  capability = "content"
	capAlert    capability = "alert"
	capCEC      capability = "cec"
	capSystem   capability = "system"
	capAccounts capability = "accounts"
)

// Principal is the authenticated service-account identity installed by middleware.
type Principal struct {
	ServiceAccountID string
	Roles            map[Role]bool
	AllAgents        bool
	AgentIDs         map[string]bool
}

// has reports whether assigned roles grant one coarse API capability.
func (p Principal) has(c capability) bool {
	if p.Roles[RoleAdministrator] {
		return true
	}
	switch c {
	case capView:
		return len(p.Roles) > 0
	case capContent:
		return p.Roles[RoleContentManager]
	case capAlert:
		return p.Roles[RoleAlertOperator]
	case capCEC:
		return p.Roles[RoleCECManager]
	case capSystem:
		return p.Roles[RoleSystemOperator]
	}
	return false
}

// allowsAgent reports whether the principal scope contains one agent.
func (p Principal) allowsAgent(id string) bool {
	return p.AllAgents || p.AgentIDs[id]
}

// principalFor retrieves the authenticated identity installed in request context.
func principalFor(r *http.Request) (Principal, bool) {
	v := r.Context().Value(authorizationContextKey{})
	p, ok := v.(Principal)
	return p, ok
}

// authMiddleware authenticates bearer tokens and logs every mutating request.
func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticateRequest(r)
		if err != nil {
			status, message := http.StatusUnauthorized, "unauthorized"
			if errors.Is(err, store.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) {
				status, message = http.StatusServiceUnavailable, "authentication storage unavailable"
			}
			writeAPIError(w, status, message)
			s.logUnauthenticatedOutcome(r, status)
			return
		}
		authorized := r.WithContext(context.WithValue(r.Context(), authorizationContextKey{}, p))
		tracked := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next(tracked, authorized)
		if tracked.status >= 400 || (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions) {
			s.logAPIOutcome(authorized, p.ServiceAccountID, tracked.status)
		}
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

// WriteHeader records only the first response status for security-outcome logging.
func (w *statusWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// Write records an implicit success status before forwarding response bytes.
func (w *statusWriter) Write(value []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(value)
}

// Unwrap preserves HTTP streaming and deadline support through the audit wrapper.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// bearerCredential checks the fixed-width token before any database lookup.
func bearerCredential(r *http.Request) (token, id string, ok bool) {
	token, ok = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != len("nds_")+32+1+64 {
		return "", "", false
	}
	fields, ok := strings.CutPrefix(token, "nds_")
	id, secret, found := strings.Cut(fields, "_")
	return token, id, ok && found && validHexBytes(id, 16) && validHexBytes(secret, 32)
}

func (s *Server) authenticateRequest(r *http.Request) (Principal, error) {
	token, id, ok := bearerCredential(r)
	if !ok {
		return Principal{}, store.ErrNotFound
	}
	authentication, err := s.store.AuthenticateAccount(r.Context(), id, token, time.Now().UTC())
	if err != nil {
		return Principal{}, err
	}
	principal := Principal{
		ServiceAccountID: authentication.AccountID,
		AllAgents:        authentication.AllAgents,
		Roles:            make(map[Role]bool, len(authentication.Roles)),
		AgentIDs:         make(map[string]bool, len(authentication.Agents)),
	}
	for _, role := range authentication.Roles {
		principal.Roles[Role(role)] = true
	}
	for _, agentID := range authentication.Agents {
		principal.AgentIDs[agentID] = true
	}
	return principal, nil
}

// requireCapability enforces both role capability and per-agent scope before a handler runs.
func requireCapability(w http.ResponseWriter, r *http.Request, c capability, agentID string) bool {
	p, ok := principalFor(r)
	if !ok || !p.has(c) || (agentID != "" && !p.allowsAgent(agentID)) {
		writeAPIError(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}
