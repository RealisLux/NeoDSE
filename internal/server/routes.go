// File purpose: Declares every operational API route with its method, authorization, scope, and handler.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/RealisLux/NeoDSE/internal/identity"
)

// apiRoute describes the security and dispatch policy for one HTTP method.
type apiRoute struct {
	capability capability
	handler    http.HandlerFunc
}

type apiMethods map[string]apiRoute

// apiRoutes lists every operation protected by the bearer/session middleware.
func (s *Server) apiRoutes() map[string]apiMethods {
	routes := map[string]apiMethods{
		"/service-accounts": {
			"GET":  {capController, s.listAccountsRoute},
			"POST": {capController, s.createAccountRoute},
		},
		"/service-accounts/{accountId}": {
			"GET":    {capController, s.getAccountRoute},
			"PUT":    {capController, s.replaceAccountRoute},
			"DELETE": {capController, s.deleteAccountRoute},
		},
		"/service-accounts/{accountId}/reset-password": {"POST": {capController, s.resetLocalRoute}},
		"/service-accounts/{accountId}/rotate-token":   {"POST": {capController, s.rotateAccountRoute}},
		"/session": {"GET": {capIdentity, s.sessionRoute}},
		"/tenants": {
			"GET":  {capIdentity, s.listTenants},
			"POST": {capController, s.writeTenant},
		},
		"/tenants/{tenantId}": {
			"GET":    {capIdentity, s.getTenant},
			"PUT":    {capController, s.writeTenant},
			"DELETE": {capController, s.deleteTenant},
		},
		"/tenants/{tenantId}/agents": {"GET": {capTargets, s.listAgents}},
		"/tenants/{tenantId}/agents/broadcast/schedule": {
			"PUT":    {capSchedules, s.writeSchedule},
			"DELETE": {capSchedules, s.writeSchedule},
		},
		"/tenants/{tenantId}/agents/broadcast/state": {"GET": {capScope, s.scopeState}},
		"/tenants/{tenantId}/agents/{agentId}": {
			"GET":    {capTargets, s.getAgentRoute},
			"DELETE": {capTenant, s.removeDisplay},
		},
		"/tenants/{tenantId}/agents/{agentId}/diagnostics":    {"GET": {capSupport, s.diagnosticStreamRoute}},
		"/tenants/{tenantId}/agents/{agentId}/display/status": {"GET": {capTargets, s.getDisplayStatusRoute}},
		"/tenants/{tenantId}/agents/{agentId}/display/stream": {"GET": {capView, s.displayStreamRoute}},
		"/tenants/{tenantId}/agents/{agentId}/proxy/revoke":   {"POST": {capContent, s.revokeWebRoute}},
		"/tenants/{tenantId}/agents/{agentId}/schedule": {
			"GET":    {capSchedules, s.getScheduleRoute},
			"PUT":    {capSchedules, s.writeSchedule},
			"DELETE": {capSchedules, s.writeSchedule},
		},
		"/tenants/{tenantId}/agents/{agentId}/settings": {
			"GET": {capTenant, s.displaySettings},
			"PUT": {capTenant, s.displaySettings},
		},
		"/tenants/{tenantId}/agents/{agentId}/state":       {"GET": {capContent, s.getAgentStateRoute}},
		"/tenants/{tenantId}/agents/{agentId}/{operation}": {"POST": {capSystem, s.dispatchSystemOperation}},
		"/tenants/{tenantId}/display-settings": {
			"GET": {capTenant, s.displaySettings},
			"PUT": {capTenant, s.displaySettings},
		},
		"/tenants/{tenantId}/events/{eventId}": {"GET": {capTargets, s.eventStateHandler}},
		"/tenants/{tenantId}/groups": {
			"GET":  {capGroups, s.listGroups},
			"POST": {capTenant, s.writeGroup},
		},
		"/tenants/{tenantId}/groups/{groupId}": {
			"PUT":    {capTenant, s.writeGroup},
			"DELETE": {capTenant, s.writeGroup},
		},
		"/tenants/{tenantId}/groups/{groupId}/schedule": {
			"PUT":    {capSchedules, s.writeSchedule},
			"DELETE": {capSchedules, s.writeSchedule},
		},
		"/tenants/{tenantId}/groups/{groupId}/state":       {"GET": {capGroupState, s.scopeState}},
		"/tenants/{tenantId}/groups/{groupId}/{operation}": {"POST": {capSystem, s.dispatchSystemOperation}},
		"/tenants/{tenantId}/inventory":                    {"GET": {capTenant, s.displayInventory}},
		"/tenants/{tenantId}/members":                      {"GET": {capMembers, s.listMembers}},
		"/tenants/{tenantId}/members/{accountId}": {
			"PUT":    {capMembers, s.writeMember},
			"DELETE": {capMembers, s.writeMember},
		},
		"/tenants/{tenantId}/pairings/approve": {"POST": {capTenant, s.approvePairing}},
		"/tenants/{tenantId}/pairings/preview": {"POST": {capTenant, s.previewPairing}},
		"/tenants/{tenantId}/sounds": {
			"GET":  {capTenant, s.soundLibrary},
			"POST": {capTenant, s.soundLibrary},
		},
		"/tenants/{tenantId}/sounds/{soundId}": {
			"GET":    {capTenant, s.soundItem},
			"DELETE": {capTenant, s.soundItem},
		},
		"/tenants/{tenantId}/system/status": {"GET": {capTargets, s.systemStatusHandler}},
	}
	// These operations share methods and capabilities across all three scopes.
	actions := map[string]apiMethods{
		"/banner":              {"POST": {capAlert, s.handleBanner}},
		"/border":              {"POST": {capAlert, s.handleBorder}},
		"/display/volume":      {"POST": {capCEC, s.handleDisplayVolume}},
		"/display/{operation}": {"POST": {capCEC, s.handleDisplay}},
		"/playlist": {
			"PUT":    {capContent, s.handlePlaylist},
			"DELETE": {capContent, s.handlePlaylist},
		},
		"/playlist/reload": {"POST": {capContent, s.handleReload}},
		"/playlist/sync":   {"POST": {capContent, s.handlePlaylistReconciliation}},
		"/serial":          {"POST": {capAlert, s.handleSerial}},
		"/sound/{profile}": {"POST": {capAlert, s.handleSound}},
	}
	for _, prefix := range []string{
		"/tenants/{tenantId}/agents/{agentId}",
		"/tenants/{tenantId}/agents/broadcast",
		"/tenants/{tenantId}/groups/{groupId}",
	} {
		for path, methods := range actions {
			routes[prefix+path] = methods
		}
	}
	return routes
}

func (s *Server) registerAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/auth/session", s.browserRoute)
	// A broadcast must never match a per-agent wildcard operation.
	const agents = "/tenants/{tenantId}/agents/"
	const broadcast = agents + "broadcast/"
	agentMux, broadcastMux := http.NewServeMux(), http.NewServeMux()
	mux.Handle("/api/v1"+agents, agentMux)
	mux.Handle("/api/v1"+broadcast, broadcastMux)
	for path, methods := range s.apiRoutes() {
		target := mux
		switch {
		case strings.HasPrefix(path, broadcast):
			target = broadcastMux
		case strings.HasPrefix(path, agents):
			target = agentMux
		}
		s.registerAPIPath(target, "/api/v1"+path, methods)
	}
}

// registerAPIPath centralizes authentication, authorization, method handling, and agent existence checks.
func (s *Server) registerAPIPath(mux *http.ServeMux, pattern string, methods apiMethods) {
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
