// File purpose: Exposes tenant discovery and scoped membership controls.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/store"
)

func writeTenantError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "tenant or account not found")
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, http.StatusConflict, "tenant or membership conflicts with current state")
	default:
		writeAPIError(w, http.StatusServiceUnavailable, "tenant storage unavailable")
	}
}

func (s *Server) visibleTenants(r *http.Request, p Principal, id string) ([]store.Tenant, error) {
	if p.grants != nil {
		rows, err := s.store.DirectoryTenants(r.Context(), p.ControllerAdmin, p.grants, id)
		if err == nil && id != "" && len(rows) == 0 {
			return nil, store.ErrNotFound
		}
		return rows, err
	}
	if id == "" {
		return s.store.Tenants(r.Context(), p.ServiceAccountID)
	}
	t, err := s.store.Tenant(r.Context(), p.ServiceAccountID, id)
	return []store.Tenant{t}, err
}

func (s *Server) sessionRoute(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFor(r)
	tenants, err := s.visibleTenants(r, p, "")
	if err != nil {
		writeTenantError(w, err)
		return
	}
	type sessionTenant struct {
		store.Tenant
		Capabilities []capability `json:"capabilities"`
	}
	visible := make([]sessionTenant, 0, len(tenants))
	for _, tenant := range tenants {
		p.Roles = tenantRoleSet(tenant.Roles)
		entry := sessionTenant{Tenant: tenant, Capabilities: []capability{}}
		for _, c := range []capability{capTargets, capGroups, capView, capSupport, capContent, capSchedules, capAlert, capCEC, capSystem, capTenant, capMembers} {
			if p.has(c) {
				entry.Capabilities = append(entry.Capabilities, c)
			}
		}
		visible = append(visible, entry)
	}
	result := map[string]any{"service_account_id": p.ServiceAccountID, "global_roles": globalRoles(p.ControllerAdmin), "tenants": visible}
	if p.profile != nil {
		result["profile"] = p.profile
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFor(r)
	tenants, err := s.visibleTenants(r, p, "")
	if err != nil {
		writeTenantError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tenants)
}

func (s *Server) getTenant(w http.ResponseWriter, r *http.Request) {
	s.tenantResponse(w, r, r.PathValue("tenantId"), http.StatusOK)
}

func (s *Server) tenantResponse(w http.ResponseWriter, r *http.Request, id string, status int) {
	p, _ := principalFor(r)
	tenants, err := s.visibleTenants(r, p, id)
	if err != nil {
		writeTenantError(w, err)
		return
	}
	writeJSON(w, status, tenants[0])
}

func (s *Server) writeTenant(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !decodeJSONBody(w, r, &input) {
		return
	}
	name, description := strings.TrimSpace(input.Name), strings.TrimSpace(input.Description)
	if name == "" || len(name) > 128 || len(description) > 1024 || !utf8.ValidString(name) || !utf8.ValidString(description) || strings.ContainsAny(name, "\x00\r\n") || strings.ContainsRune(description, 0) {
		writeAPIError(w, http.StatusBadRequest, "invalid tenant name or description")
		return
	}
	id, status := r.PathValue("tenantId"), http.StatusOK
	var err error
	if r.Method == http.MethodPost {
		id, status = identity.RandomHex(16), http.StatusCreated
		err = s.store.CreateTenant(r.Context(), id, name, description, time.Now())
	} else {
		err = s.store.UpdateTenant(r.Context(), id, name, description, time.Now())
	}
	if err != nil {
		writeTenantError(w, err)
		return
	}
	if status == http.StatusCreated {
		auditFields(w, "created_tenant_id", id)
	}
	s.tenantResponse(w, r, id, status)
}

func (s *Server) deleteTenant(w http.ResponseWriter, r *http.Request) {
	err := s.store.DeleteTenant(r.Context(), r.PathValue("tenantId"))
	if errors.Is(err, store.ErrConflict) {
		writeAPIError(w, http.StatusConflict, "remove displays before deleting this tenant")
		return
	}
	if err != nil {
		writeTenantError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) {
	members, err := s.store.Memberships(r.Context(), r.PathValue("tenantId"))
	if err != nil {
		writeTenantError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, members)
}

func validTenantRole(role string) bool {
	return Role(role) == RoleTenantAdmin || functionalRoles[Role(role)]
}

func (s *Server) writeMember(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Roles []string `json:"roles"`
	}
	if r.Method == http.MethodPut {
		if !decodeJSONBody(w, r, &input) {
			return
		}
		if len(input.Roles) == 0 || len(input.Roles) > len(functionalRoles)+1 {
			writeAPIError(w, http.StatusBadRequest, "provide at least one tenant role")
			return
		}
		seen := make(map[string]bool)
		for _, role := range input.Roles {
			if !validTenantRole(role) || seen[role] {
				writeAPIError(w, http.StatusBadRequest, "invalid or duplicate tenant role")
				return
			}
			seen[role] = true
		}
	}
	p, _ := principalFor(r)
	target := r.PathValue("accountId")
	self := p.ServiceAccountID == target
	if self && !p.ControllerAdmin {
		writeAPIError(w, http.StatusForbidden, "only controller admins can change their own tenant roles")
		return
	}
	access := store.MembershipAccess{Admin: p.ControllerAdmin, Operators: p.has(capTenant) || self}
	if err := s.store.ReplaceMembership(r.Context(), p.TenantID, target, input.Roles, access); err != nil {
		if errors.Is(err, store.ErrGrantDenied) {
			writeAPIError(w, http.StatusForbidden, "permission required for each changed role")
			return
		}
		writeTenantError(w, err)
		return
	}
	auditFields(w, "roles", input.Roles)
	w.WriteHeader(http.StatusNoContent)
}
