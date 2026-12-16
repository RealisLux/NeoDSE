// File purpose: Exposes tenant discovery and global administrator membership controls.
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

func (s *Server) sessionRoute(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFor(r)
	tenants, err := s.store.Tenants(r.Context(), p.ServiceAccountID)
	if err != nil {
		writeTenantError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"service_account_id": p.ServiceAccountID, "is_administrator": p.Administrator, "tenants": tenants})
}

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFor(r)
	tenants, err := s.store.Tenants(r.Context(), p.ServiceAccountID)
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
	tenant, err := s.store.Tenant(r.Context(), p.ServiceAccountID, id)
	if err != nil {
		writeTenantError(w, err)
		return
	}
	writeJSON(w, status, tenant)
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
	s.tenantResponse(w, r, id, status)
}

func (s *Server) deleteTenant(w http.ResponseWriter, r *http.Request) {
	err := s.store.DeleteTenant(r.Context(), r.PathValue("tenantId"), time.Now())
	if errors.Is(err, store.ErrConflict) {
		writeAPIError(w, http.StatusConflict, "remove displays and active invitations before deleting this tenant")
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

func (s *Server) writeMember(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Roles []string `json:"roles"`
	}
	if r.Method == http.MethodPut {
		if !decodeJSONBody(w, r, &input) {
			return
		}
		if len(input.Roles) == 0 || len(input.Roles) > len(tenantRoles) {
			writeAPIError(w, http.StatusBadRequest, "provide at least one tenant role")
			return
		}
		seen := make(map[string]bool)
		for _, role := range input.Roles {
			if !tenantRoles[Role(role)] || seen[role] {
				writeAPIError(w, http.StatusBadRequest, "invalid or duplicate tenant role")
				return
			}
			seen[role] = true
		}
	}
	if err := s.store.ReplaceMembership(r.Context(), r.PathValue("tenantId"), r.PathValue("accountId"), input.Roles); err != nil {
		writeTenantError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
