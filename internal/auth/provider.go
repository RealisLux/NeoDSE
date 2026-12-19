// File purpose: Defines the sign-in extension point shared by the HTTP API and dashboard.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package auth verifies credentials and supplies revocable identities to the controller.
package auth

import (
	"context"
	"errors"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/store"
)

// Method describes an interactive sign-in form. The ID selects exactly one
// provider. There is no fallback to another credential source on failure.
type Method struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Form  string `json:"form"` // password, setup or token
}

type Credentials struct {
	Provider string `json:"provider"`
	Username string `json:"username"`
	Password string `json:"password"`
	Setup    string `json:"setup_code"`
}

// Identity is an immutable snapshot. Nil Grants uses persisted memberships.
// A non-nil map is authoritative, even when empty.
type Identity struct {
	store.Authentication
	Grants map[string][]string
}

// Session must be called before issuing access and on every subsequent check.
// Retain only non-secret references or digests. Return store.ErrNotFound to deny.
type Session func(context.Context, time.Time) (Identity, error)

type Provider interface {
	Method() Method
	Login(context.Context, Credentials, time.Time) (Session, error)
}

// Providers is the composition point for dashboard sign-in. A method left out
// here is unavailable both to discovery and to direct login requests.
func Providers(cfg config.Authentication, db *store.Store, validRole func(string) bool) ([]Provider, error) {
	var providers []Provider
	if !cfg.DisableLocal {
		providers = append(providers, Local{Store: db})
	}
	directory, err := NewDirectory(cfg.LDAP, validRole)
	if err != nil {
		return nil, err
	}
	if directory != nil {
		providers = append(providers, directory)
	}
	if !cfg.DisableLocal {
		providers = append(providers, Local{Store: db, Setup: true})
	}
	if !cfg.DisableTokenLogin && !cfg.RequireTOTP {
		providers = append(providers, Token{Store: db})
	}
	if len(providers) == 0 {
		return nil, errors.New("at least one dashboard sign-in method is required")
	}
	seen := map[string]bool{}
	for _, provider := range providers {
		method := provider.Method()
		if method.ID == "" || seen[method.ID] || method.Label == "" || (method.Form != "password" && method.Form != "token" && method.Form != "setup") {
			return nil, errors.New("invalid or duplicate sign-in method")
		}
		seen[method.ID] = true
	}
	return providers, nil
}
