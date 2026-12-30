// File purpose: Authenticates dashboard sessions and API tokens and enforces tenant role authorization.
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

	"github.com/RealisLux/NeoDSE/internal/auth"
	"github.com/RealisLux/NeoDSE/internal/store"
)

// Role identifies one authorization role.
type Role string

const (
	RoleControllerAdmin Role = "controller_admin"
	RoleTenantAdmin     Role = "tenant_admin"
	RoleScheduleManager Role = "schedule_manager"
	RoleViewer          Role = "viewer"
	RoleSupport         Role = "support"
	RoleContentManager  Role = "content_manager"
	RoleAlertOperator   Role = "alert_operator"
	RoleCECManager      Role = "cec_manager"
	RoleSystemOperator  Role = "system_operator"
)

var functionalRoles = map[Role]bool{
	RoleViewer: true, RoleSupport: true, RoleContentManager: true, RoleAlertOperator: true,
	RoleCECManager: true, RoleSystemOperator: true, RoleScheduleManager: true,
}

type capability string

const (
	capIdentity   capability = "identity"
	capGroups     capability = "groups"
	capView       capability = "view"
	capSupport    capability = "support"
	capTargets    capability = "targets"
	capScope      capability = "scope"
	capGroupState capability = "group_state"
	capContent    capability = "content"
	capAlert      capability = "alert"
	capCEC        capability = "cec"
	capSystem     capability = "system"
	capController capability = "controller_admin"
	capTenant     capability = "tenant_admin"
	capMembers    capability = "members"
	capSchedules  capability = "schedules"
)

// Principal is the authenticated identity installed by middleware.
type Principal struct {
	authority auth.Session
	profile   *browserProfile
	auth.Identity
	Roles    map[Role]bool
	TenantID string
}

// has reports whether assigned roles grant one coarse API capability.
func (p Principal) has(c capability) bool {
	switch c {
	case capIdentity:
		return true
	case capController:
		return p.ControllerAdmin
	case capTenant:
		return p.Roles[RoleTenantAdmin]
	case capMembers:
		return p.ControllerAdmin || p.Roles[RoleTenantAdmin]
	case capSchedules:
		return p.Roles[RoleScheduleManager]
	case capGroups:
		return p.has(capTenant) || p.has(capTargets)
	case capView:
		return p.Roles[RoleViewer]
	case capSupport:
		return p.Roles[RoleSupport]
	case capGroupState:
		return p.has(capTenant) || p.has(capScope)
	case capScope:
		return p.has(capContent) || p.has(capSchedules)
	case capTargets:
		for role, assigned := range p.Roles {
			if assigned && functionalRoles[role] {
				return true
			}
		}
		return false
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

// principalFor retrieves the authenticated identity installed in request context.
func principalFor(r *http.Request) (Principal, bool) {
	v := r.Context().Value(authorizationContextKey{})
	p, ok := v.(Principal)
	return p, ok
}

// authMiddleware checks request credentials and audits mutations.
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
		if p.TenantID != "" {
			if err := s.loadTenant(r.Context(), &p); err != nil {
				status, message := http.StatusNotFound, "tenant not found"
				if !errors.Is(err, store.ErrNotFound) {
					status, message = http.StatusServiceUnavailable, "authorization unavailable"
				}
				writeAPIError(w, status, message)
				s.logAPIOutcome(r, p.AccountID, status)
				return
			}
		}
		authorized := r.WithContext(context.WithValue(r.Context(), authorizationContextKey{}, p))
		tracked := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next(tracked, authorized)
		if tracked.status >= 400 || (r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions) {
			s.logAPIOutcome(authorized, p.AccountID, tracked.status, tracked.fields...)
		}
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
	fields []any
	actor  string
}

// auditFields adds only explicitly selected, non-sensitive metadata to this request's single outcome.
func auditFields(w http.ResponseWriter, fields ...any) {
	if tracked, ok := w.(*statusWriter); ok {
		tracked.fields = append(tracked.fields, fields...)
	}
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

func (s *Server) authenticateRequest(r *http.Request) (Principal, error) {
	var authority auth.Session
	var browser *browserSession
	if len(r.Header.Values("Authorization")) == 0 {
		key := cookieKey(r)
		browser = s.browserSession(key)
		if browser == nil || r.Header.Get("X-NeoDSE-CSRF") != browser.csrf || http.NewCrossOriginProtection().Check(r) != nil {
			return Principal{}, store.ErrNotFound
		}
		authority = s.browserAuthority(key)
	} else {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(r.Header.Values("Authorization")) != 1 {
			return Principal{}, store.ErrNotFound
		}
		var err error
		authority, err = (auth.Token{Store: s.store}).Login(r.Context(), auth.Credentials{Password: raw}, s.now())
		if err != nil {
			return Principal{}, err
		}
	}
	user, err := authority(r.Context(), s.now())
	if err != nil {
		return Principal{}, err
	}
	if browser != nil && r.Header.Get("X-NeoDSE-Activity") == "1" && r.URL.Path == "/api/v1/session" {
		s.browserMu.Lock()
		browser.idle = s.now().Add(s.idleTimeout())
		s.browserMu.Unlock()
	}
	p := Principal{Identity: user, TenantID: r.PathValue("tenantId"), authority: authority}
	if browser != nil {
		profile := browser.profile
		if user.AccountName != "" {
			profile.Username = user.AccountName
		}
		p.profile = &profile
	}
	return p, nil
}

// The directory grant map is authoritative even when empty. Both ordinary
// requests and live streams must recheck access to the selected tenant.
func (s *Server) loadTenant(ctx context.Context, p *Principal) error {
	if !validHexBytes(p.TenantID, 16) {
		return store.ErrNotFound
	}
	if p.Grants != nil {
		tenants, err := s.visibleTenants(ctx, *p, p.TenantID)
		if err != nil {
			return err
		}
		p.Roles = tenantRoleSet(tenants[0].Roles)
		return nil
	}
	roles, err := s.store.TenantRoles(ctx, p.Authentication, p.TenantID)
	if err != nil {
		return err
	}
	p.Roles = tenantRoleSet(roles)
	return nil
}

func tenantRoleSet(roles []string) map[Role]bool {
	set := make(map[Role]bool, len(roles))
	for _, role := range roles {
		set[Role(role)] = true
	}
	return set
}

// requireCapability enforces the capability for the selected tenant before a handler runs.
func requireCapability(w http.ResponseWriter, r *http.Request, c capability) bool {
	p, ok := principalFor(r)
	if !ok || !p.has(c) {
		writeAPIError(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

// streamAuthorized checks the original session, current tenant grant and same
// enrolled device before capture, after setup and throughout either stream.
func (s *Server) streamAuthorized(ctx context.Context, authority auth.Session, agent string, session *agentSession, required capability) bool {
	ctx, cancel := context.WithTimeout(ctx, storeOperationTimeout)
	defer cancel()
	if authority == nil || session == nil {
		return false
	}
	user, err := authority(ctx, s.now())
	if err != nil {
		return false
	}
	p := Principal{Identity: user, TenantID: session.tenantID}
	return s.loadTenant(ctx, &p) == nil && p.has(required) && s.authenticatedSession(ctx, agent) == session
}

// startStream commits the response only after the agent and viewer are authorized.
func (s *Server) startStream(w http.ResponseWriter, r *http.Request, contentType string, deadline time.Time) *http.ResponseController {
	response := http.NewResponseController(w)
	if response.SetWriteDeadline(deadline) != nil {
		writeAPIError(w, http.StatusInternalServerError, "streaming unavailable")
		return nil
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	p, _ := principalFor(r)
	s.logAPIOutcome(r, p.AccountID, http.StatusOK)
	if response.Flush() != nil {
		return nil
	}
	return response
}
