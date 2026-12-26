// File purpose: Validates service-account API input and delegates all persistence to the concrete store.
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
	"unicode/utf8"

	"github.com/RealisLux/NeoDSE/internal/store"
)

var errInvalidAccount = errors.New("invalid service account")
var errBootstrapExists = errors.New("service accounts already exist")

type serviceAccount struct {
	Local       bool    `json:"local,omitempty"`
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	GlobalRoles []Role  `json:"global_roles"`
	ExpiresAt   *string `json:"expires_at,omitempty"`
	Disabled    bool    `json:"disabled"`
	CreatedAt   string  `json:"created_at"`
	UpdatedAt   string  `json:"updated_at"`
	LastUsedAt  *string `json:"last_used_at,omitempty"`
}

const defaultTokenLifetime = 90 * 24 * time.Hour

type serviceAccountInput struct {
	NoExpiry    bool       `json:"no_expiry,omitempty"`
	Local       bool       `json:"local,omitempty"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	GlobalRoles []Role     `json:"global_roles"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Disabled    bool       `json:"disabled"`
}

func globalRoles(admin bool) []Role {
	if admin {
		return []Role{RoleControllerAdmin}
	}
	return []Role{}
}

func (input serviceAccountInput) controllerAdmin() bool {
	return len(input.GlobalRoles) == 1 && input.GlobalRoles[0] == RoleControllerAdmin
}

// validateServiceAccountInput validates global identity attributes.
func validateServiceAccountInput(input serviceAccountInput, now time.Time) error {
	if input.NoExpiry && (input.ExpiresAt != nil || input.Local) {
		return errInvalidAccount
	}
	name := strings.TrimSpace(input.Name)
	description := strings.TrimSpace(input.Description)
	if (len(input.GlobalRoles) > 0 && !input.controllerAdmin()) || name == "" || len(name) > 128 || strings.ContainsAny(name, "\x00\r\n") || len(description) > 1024 || !utf8.ValidString(name) || !utf8.ValidString(description) ||
		(input.ExpiresAt != nil && !input.ExpiresAt.After(now)) {
		return errInvalidAccount
	}
	return nil
}

// createServiceAccount validates input and returns the local temporary password or API service token.
func (s *Server) createServiceAccount(ctx context.Context, input serviceAccountInput, requireEmpty bool) (serviceAccount, string, error) {
	input.Name = strings.TrimSpace(input.Name)
	input.Description = strings.TrimSpace(input.Description)
	now := s.now().UTC()
	if !input.Local && input.ExpiresAt == nil && !input.NoExpiry {
		expiry := now.Add(defaultTokenLifetime)
		input.ExpiresAt = &expiry
	}
	if err := validateServiceAccountInput(input, now); err != nil {
		return serviceAccount{}, "", err
	}
	account, token, err := s.store.CreateAccount(ctx, storeAccountInput(input), requireEmpty, now)
	if requireEmpty && errors.Is(err, store.ErrConflict) {
		return serviceAccount{}, "", errBootstrapExists
	}
	return serverAccount(account), token, err
}

func (s *Server) resetLocalRoute(w http.ResponseWriter, r *http.Request) {
	if s.config.Authentication.DisableLocal {
		writeAPIError(w, 403, "local sign-in disabled")
		return
	}
	code, err := s.store.ResetLocal(r.Context(), r.PathValue("accountId"), s.now())
	if err != nil {
		writeAccountError(w, err, "reset")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"temporary_password": code})
}

// rotateAccountRoute rotates token material without changing tenant access.
func (s *Server) rotateAccountRoute(w http.ResponseWriter, r *http.Request) {
	token, err := s.store.RotateAccountToken(r.Context(), r.PathValue("accountId"), s.now().UTC())
	if err != nil {
		writeAccountError(w, err, "rotate")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

// listAccountsRoute returns service accounts without exposing token material.
func (s *Server) listAccountsRoute(w http.ResponseWriter, r *http.Request) {
	accounts, err := s.store.Accounts(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	result := make([]serviceAccount, 0, len(accounts))
	for _, account := range accounts {
		result = append(result, serverAccount(account))
	}
	writeJSON(w, http.StatusOK, result)
}

// createAccountRoute returns the initial credential once, using the field for the account type.
func (s *Server) createAccountRoute(w http.ResponseWriter, r *http.Request) {
	var input serviceAccountInput
	if !decodeJSONBody(w, r, &input) {
		return
	}
	if input.Local && s.config.Authentication.DisableLocal {
		writeAPIError(w, 403, "local sign-in disabled")
		return
	}
	account, token, err := s.createServiceAccount(r.Context(), input, false)
	if err != nil {
		writeAccountError(w, err, "create")
		return
	}
	auditFields(w, "account_id", account.ID, "local", account.Local, "no_expiry", input.NoExpiry, "controller_admin", input.controllerAdmin())
	if account.Local {
		writeJSON(w, http.StatusCreated, map[string]any{"service_account": account, "temporary_password": token})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"service_account": account, "token": token})
}

// getAccountRoute returns the service account selected by the route.
func (s *Server) getAccountRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("accountId")
	account, err := s.store.Account(r.Context(), id)
	if err != nil {
		writeAccountError(w, err, "get")
		return
	}
	writeJSON(w, http.StatusOK, serverAccount(account))
}

// replaceAccountRoute protects the active administrator.
func (s *Server) replaceAccountRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("accountId")
	var input serviceAccountInput
	if !decodeJSONBody(w, r, &input) {
		return
	}
	principal, _ := principalFor(r)
	input.Name = strings.TrimSpace(input.Name)
	input.Description = strings.TrimSpace(input.Description)
	current, err := s.store.Account(r.Context(), id)
	if err != nil {
		writeAccountError(w, err, "update")
		return
	}
	// A controller administrator cannot change the lifetime of its own
	// authority. A different administrator can edit it, including on tokens.
	if principal.ServiceAccountID == id && (input.Disabled || !input.controllerAdmin() ||
		(input.ExpiresAt == nil) != (current.ExpiresAt == nil) ||
		input.ExpiresAt != nil && !input.ExpiresAt.Equal(*current.ExpiresAt)) {
		writeAPIError(w, http.StatusConflict, "cannot change active administrator access")
		return
	}
	input.Local = current.Local
	if !input.Local && input.ExpiresAt == nil && !input.NoExpiry {
		writeAPIError(w, 400, "set expires_at or explicitly choose no_expiry")
		return
	}
	now := s.now().UTC()
	if err := validateServiceAccountInput(input, now); err != nil {
		writeAccountError(w, err, "update")
		return
	}
	account, err := s.store.ReplaceAccount(r.Context(), id, storeAccountInput(input), now)
	if err != nil {
		writeAccountError(w, err, "update")
		return
	}
	auditFields(w, "no_expiry", input.NoExpiry, "controller_admin", input.controllerAdmin(), "disabled", input.Disabled)
	writeJSON(w, http.StatusOK, serverAccount(account))
}

// deleteAccountRoute prevents an administrator from deleting its own identity.
func (s *Server) deleteAccountRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("accountId")
	principal, _ := principalFor(r)
	if principal.ServiceAccountID == id {
		writeAPIError(w, http.StatusConflict, "cannot delete the active administrator")
		return
	}
	if err := s.store.DeleteAccount(r.Context(), id); err != nil {
		writeAccountError(w, err, "delete")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// storeAccountInput converts identity metadata into store values.
func storeAccountInput(input serviceAccountInput) store.AccountInput {
	return store.AccountInput{Local: input.Local, Name: input.Name, Description: input.Description, ControllerAdmin: input.controllerAdmin(), ExpiresAt: input.ExpiresAt, Disabled: input.Disabled}
}

// serverAccount converts a dependency-free store account into its API projection.
func serverAccount(account store.Account) serviceAccount {
	return serviceAccount{
		Local: account.Local, ID: account.ID, Name: account.Name, Description: account.Description,
		GlobalRoles: globalRoles(account.ControllerAdmin), ExpiresAt: formatAPIOptionalTimestamp(account.ExpiresAt, time.RFC3339Nano),
		Disabled: account.Disabled, CreatedAt: formatAPITimestamp(account.CreatedAt), UpdatedAt: formatAPITimestamp(account.UpdatedAt),
		LastUsedAt: formatAPIOptionalTimestamp(account.LastUsedAt, time.RFC3339),
	}
}

// writeAccountError maps stable store and validation outcomes to public responses.
func writeAccountError(w http.ResponseWriter, err error, operation string) {
	switch {
	case errors.Is(err, errInvalidAccount):
		writeAPIError(w, http.StatusBadRequest, "invalid service account")
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "service account not found")
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, http.StatusConflict, "service account conflicts with current state")
	default:
		writeAPIError(w, http.StatusInternalServerError, "could not "+operation+" service account")
	}
}
