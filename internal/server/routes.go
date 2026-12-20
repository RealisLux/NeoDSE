// File purpose: Declares every operational API route with its method, authorization, scope, and handler.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"maps"
	"net/http"
	"slices"

	"github.com/RealisLux/NeoDSE/internal/identity"
)

// apiRoute describes the security and dispatch policy for one HTTP method.
type apiRoute struct {
	capability capability
	handler    http.HandlerFunc
}

// registerAPIRoutes installs the complete authenticated API surface.
func (s *Server) registerAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/auth/session", s.browserRoute)
	s.registerAPIPath(mux, "/api/v1/session", map[string]apiRoute{
		http.MethodGet: {capability: capIdentity, handler: s.sessionRoute},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/agents", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.listAgents},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/inventory", map[string]apiRoute{
		http.MethodGet: {capability: capTenant, handler: s.displayInventory},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/groups", map[string]apiRoute{
		http.MethodGet:  {capability: capGroups, handler: s.listGroups},
		http.MethodPost: {capability: capTenant, handler: s.writeGroup},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/groups/{groupId}", map[string]apiRoute{
		http.MethodPut:    {capability: capTenant, handler: s.writeGroup},
		http.MethodDelete: {capability: capTenant, handler: s.writeGroup},
	})
	agentMux := http.NewServeMux()
	broadcastMux := http.NewServeMux()
	mux.Handle("/api/v1/tenants/{tenantId}/agents/broadcast/", broadcastMux)
	mux.Handle("/api/v1/tenants/{tenantId}/agents/", agentMux)
	s.registerAPIPath(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}", map[string]apiRoute{
		http.MethodGet:    {capability: capView, handler: s.getAgentRoute},
		http.MethodDelete: {capability: capTenant, handler: s.removeDisplay},
	})
	s.registerAPIPath(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}/state", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.getAgentStateRoute},
	})
	s.registerAPIPath(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}/proxy/revoke", map[string]apiRoute{
		http.MethodPost: {capability: capContent, handler: s.revokeWebRoute},
	})
	s.registerAPIPath(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}/display/status", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.getDisplayStatusRoute},
	})
	s.registerAPIPath(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}/diagnostics", map[string]apiRoute{
		http.MethodGet: {capability: capSystem, handler: s.diagnosticStreamRoute},
	})
	s.registerAPIPath(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}/display/stream", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.displayStreamRoute},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/sounds/{soundId}", map[string]apiRoute{
		http.MethodGet:    {capability: capTenant, handler: s.soundItem},
		http.MethodDelete: {capability: capTenant, handler: s.soundItem},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/sounds", map[string]apiRoute{
		http.MethodGet:  {capability: capTenant, handler: s.soundLibrary},
		http.MethodPost: {capability: capTenant, handler: s.soundLibrary},
	})
	s.registerAPIPath(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}/settings", map[string]apiRoute{
		http.MethodGet: {capability: capTenant, handler: s.displaySettings},
		http.MethodPut: {capability: capTenant, handler: s.displaySettings},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/display-settings", map[string]apiRoute{
		http.MethodGet: {capability: capTenant, handler: s.displaySettings},
		http.MethodPut: {capability: capTenant, handler: s.displaySettings},
	})
	s.registerActionRoutes(agentMux, "/api/v1/tenants/{tenantId}/agents/{agentId}", false)
	s.registerActionRoutes(broadcastMux, "/api/v1/tenants/{tenantId}/agents/broadcast", true)
	s.registerActionRoutes(mux, "/api/v1/tenants/{tenantId}/groups/{groupId}", true)
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/groups/{groupId}/state", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.scopeState},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/groups/{groupId}/schedules", map[string]apiRoute{
		http.MethodPost:   {capability: capSchedules, handler: s.createScheduleRoute},
		http.MethodDelete: {capability: capSchedules, handler: s.deleteScheduleRoute},
	})
	s.registerAPIPath(broadcastMux, "/api/v1/tenants/{tenantId}/agents/broadcast/state", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.scopeState},
	})
	s.registerAPIPath(broadcastMux, "/api/v1/tenants/{tenantId}/agents/broadcast/schedules", map[string]apiRoute{
		http.MethodPost:   {capability: capSchedules, handler: s.createScheduleRoute},
		http.MethodDelete: {capability: capSchedules, handler: s.deleteScheduleRoute},
	})
	s.registerScheduleRoutes(agentMux)
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/events/{eventId}", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.eventStateHandler},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/system/status", map[string]apiRoute{
		http.MethodGet: {capability: capView, handler: s.systemStatusHandler},
	})
	s.registerAccountRoutes(mux)
	s.registerAPIPath(mux, "/api/v1/tenants", map[string]apiRoute{
		http.MethodGet:  {capability: capIdentity, handler: s.listTenants},
		http.MethodPost: {capability: capController, handler: s.writeTenant},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}", map[string]apiRoute{
		http.MethodGet:    {capability: capIdentity, handler: s.getTenant},
		http.MethodPut:    {capability: capController, handler: s.writeTenant},
		http.MethodDelete: {capability: capController, handler: s.deleteTenant},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/members", map[string]apiRoute{
		http.MethodGet: {capability: capMembers, handler: s.listMembers},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/members/{accountId}", map[string]apiRoute{
		http.MethodPut:    {capability: capMembers, handler: s.writeMember},
		http.MethodDelete: {capability: capMembers, handler: s.writeMember},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/pairings/preview", map[string]apiRoute{
		http.MethodPost: {capability: capTenant, handler: s.previewPairing},
	})
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/pairings/approve", map[string]apiRoute{
		http.MethodPost: {capability: capTenant, handler: s.approvePairing},
	})
}

// registerActionRoutes gives individual, group and broadcast operations the same
// methods, capability requirements, and payload handling.
func (s *Server) registerActionRoutes(mux *http.ServeMux, prefix string, broadcast bool) {
	action := func(path string, capability capability, handler func(http.ResponseWriter, *http.Request, string), methods ...string) {
		route := apiRoute{capability: capability, handler: func(w http.ResponseWriter, r *http.Request) {
			target := r.PathValue("agentId")
			if broadcast {
				target = broadcastTarget
			}
			handler(w, r, target)
		}}
		routes := make(map[string]apiRoute, len(methods))
		for _, method := range methods {
			routes[method] = route
		}
		s.registerAPIPath(mux, prefix+path, routes)
	}
	action("/playlist", capContent, s.handlePlaylist, http.MethodPut, http.MethodDelete)
	action("/playlist/sync", capContent, s.handlePlaylistReconciliation, http.MethodPost)
	action("/playlist/reload", capContent, s.handleReload, http.MethodPost)
	action("/display/volume", capCEC, s.handleDisplayVolume, http.MethodPost)
	action("/display/{operation}", capCEC, s.handleDisplay, http.MethodPost)
	action("/sound/{profile}", capAlert, s.handleSound, http.MethodPost)
	action("/serial", capAlert, s.handleSerial, http.MethodPost)
	action("/banner", capAlert, s.handleBanner, http.MethodPost)
	action("/border", capAlert, s.handleBorder, http.MethodPost)
	action("/{operation}", capSystem, s.dispatchSystemOperation, http.MethodPost)
}

// registerScheduleRoutes installs one schedule resource for each agent.
func (s *Server) registerScheduleRoutes(mux *http.ServeMux) {
	s.registerAPIPath(mux, "/api/v1/tenants/{tenantId}/agents/{agentId}/schedules", map[string]apiRoute{
		http.MethodGet:    {capability: capView, handler: s.listSchedulesRoute},
		http.MethodPost:   {capability: capSchedules, handler: s.createScheduleRoute},
		http.MethodDelete: {capability: capSchedules, handler: s.deleteScheduleRoute},
	})
}

// registerAccountRoutes installs administrator-only service-account routes.
func (s *Server) registerAccountRoutes(mux *http.ServeMux) {
	s.registerAPIPath(mux, "/api/v1/service-accounts", map[string]apiRoute{
		http.MethodGet:  {capability: capController, handler: s.listAccountsRoute},
		http.MethodPost: {capability: capController, handler: s.createAccountRoute},
	})
	s.registerAPIPath(mux, "/api/v1/service-accounts/{accountId}", map[string]apiRoute{
		http.MethodGet:    {capability: capController, handler: s.getAccountRoute},
		http.MethodPut:    {capability: capController, handler: s.replaceAccountRoute},
		http.MethodDelete: {capability: capController, handler: s.deleteAccountRoute},
	})
	s.registerAPIPath(mux, "/api/v1/service-accounts/{accountId}/reset-password", map[string]apiRoute{
		http.MethodPost: {capability: capController, handler: s.resetLocalRoute},
	})
	s.registerAPIPath(mux, "/api/v1/service-accounts/{accountId}/rotate-token", map[string]apiRoute{
		http.MethodPost: {capability: capController, handler: s.rotateAccountRoute},
	})
}

// registerAPIPath centralizes authentication, authorization, method handling, and agent existence checks.
func (s *Server) registerAPIPath(mux *http.ServeMux, pattern string, methods map[string]apiRoute) {
	allowed := slices.Sorted(maps.Keys(methods))
	mux.HandleFunc(pattern, s.authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		route, exists := methods[r.Method]
		if !exists {
			writeMethodNotAllowed(w, allowed...)
			return
		}
		agentID := r.PathValue("agentId")
		if agentID != "" && !identity.ValidAgentID(agentID) {
			writeAPIError(w, http.StatusNotFound, "agent not found")
			return
		}
		if agentID != "" {
			exists, err := s.store.AgentExists(r.Context(), r.PathValue("tenantId"), agentID)
			if err != nil {
				writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
				return
			}
			if !exists {
				writeAPIError(w, http.StatusNotFound, "agent not found")
				return
			}
		}
		if !requireCapability(w, r, route.capability) {
			return
		}
		if id := r.PathValue("groupId"); id != "" {
			if !validHexBytes(id, 16) {
				writeAPIError(w, 404, "group not found")
				return
			}
			if requestScope(r).Revision <= 0 {
				writeAPIError(w, 400, "group revision required")
				return
			}
		}
		if id := r.PathValue("accountId"); id != "" && !validHexBytes(id, 16) {
			writeAPIError(w, http.StatusNotFound, "service account not found")
			return
		}
		route.handler(w, r)
	}))
}
