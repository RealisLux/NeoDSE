// File purpose: Manages bounded, revocable dashboard sessions for local and LDAP users.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RealisLux/NeoDSE/internal/auth"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/store"
)

const browserCookie = "__Host-neodse"

type sessionKey [32]byte

type browserProfile struct {
	Username    string `json:"username"`
	Provider    string `json:"provider"`
	TOTPEnabled bool   `json:"totp_enabled"`
}

type browserSession struct {
	accountID     string
	profile       browserProfile
	csrf          string
	authority     auth.Session
	expires, idle time.Time // idle is protected by browserMu
}

func cookieKey(r *http.Request) sessionKey {
	cookie, err := r.Cookie(browserCookie)
	if err != nil || !validHexBytes(cookie.Value, 32) {
		return sessionKey{}
	}
	return sha256.Sum256([]byte(cookie.Value))
}

func (b *browserSession) expired(now time.Time) bool {
	return !now.Before(b.expires) || !now.Before(b.idle)
}

func (s *Server) browserSession(key sessionKey) *browserSession {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	b := s.browsers[key]
	if b != nil && b.expired(s.now()) {
		delete(s.browsers, key)
		return nil
	}
	return b
}

func (s *Server) forgetBrowser(key sessionKey) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	delete(s.browsers, key)
}

// browserRoute is separate from the bearer API. Discovery and login require a
// custom same-origin header. Every subsequent operation also proves knowledge
// of this session's nonce, including reads from other tabs after account changes.
func (s *Server) browserRoute(w http.ResponseWriter, r *http.Request) {
	tracked := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	s.handleBrowserSession(tracked, r)
	if tracked.actor != "" {
		s.logAPIOutcome(r, tracked.actor, tracked.status, tracked.fields...)
	} else if tracked.status >= 400 {
		s.logUnauthenticatedOutcome(r, tracked.status)
	}
}

func browserAudit(w http.ResponseWriter, actor, action string) {
	if tracked, ok := w.(*statusWriter); ok {
		tracked.actor = actor
		auditFields(w, "credential_action", action)
	}
}

func (s *Server) handleBrowserSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeMethodNotAllowed(w, http.MethodDelete, http.MethodGet, http.MethodPost)
		return
	}
	if r.Header.Get("X-NeoDSE-Browser") != "1" || r.Header.Get("Authorization") != "" || http.NewCrossOriginProtection().Check(r) != nil {
		writeAPIError(w, 403, "same-origin browser request required")
		return
	}
	key := cookieKey(r)
	b := s.browserSession(key)
	switch r.Method {
	case http.MethodGet:
		csrf := ""
		if b != nil {
			csrf = b.csrf
		}
		methods := []auth.Method{}
		for _, p := range s.providers {
			methods = append(methods, p.Method())
		}
		writeJSON(w, 200, map[string]any{"methods": methods, "csrf": csrf, "require_totp": s.config.Authentication.RequireTOTP})
	case http.MethodPost:
		s.login(w, r, b)
	case http.MethodDelete:
		if b == nil || b.csrf != r.Header.Get("X-NeoDSE-CSRF") {
			writeAPIError(w, 401, "unauthorized")
			return
		}
		browserAudit(w, b.accountID, "logout")
		s.forgetBrowser(key)
		setBrowserCookie(w, "", -1)
		w.WriteHeader(204)
	}
}

func setBrowserCookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, b *browserSession) {
	if !s.loginAttempts.allow(r.RemoteAddr, s.now(), 15, 120) {
		writeAPIError(w, 429, "too many login attempts")
		return
	}
	var input struct {
		auth.Credentials
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		Action          string `json:"totp_action"`
		Challenge       string `json:"challenge"`
		Code            string `json:"code"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if !decodeJSONBody(w, r, &input) {
		return
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		writeAPIError(w, 429, "login busy")
		return
	}
	if input.NewPassword != "" || input.CurrentPassword != "" {
		if input.Credentials != (auth.Credentials{}) || input.Code != "" || input.Action != "" {
			writeAPIError(w, 400, "invalid password change fields")
			return
		}
		if len(input.NewPassword) > 1024 || strings.ContainsRune(input.NewPassword, 0) {
			writeAPIError(w, 400, "use at most 1024 bytes and no null characters")
			return
		}
		if utf8.RuneCountInString(input.NewPassword) < 15 {
			writeAPIError(w, 400, "choose a new password of at least 15 characters")
			return
		}
		switch {
		case input.CurrentPassword == "" && validHexBytes(input.Challenge, 32):
			s.completePassword(w, r, input.Challenge, input.NewPassword)
		case input.Challenge == "" && input.CurrentPassword != "" && len(input.CurrentPassword) <= 1024 && !strings.ContainsRune(input.CurrentPassword, 0):
			s.changePassword(w, r, input.CurrentPassword, input.NewPassword)
		default:
			writeAPIError(w, 400, "invalid password change fields")
		}
		return
	}
	if input.Challenge != "" || input.Code != "" {
		if input.Credentials != (auth.Credentials{}) || input.Action != "" || !validHexBytes(input.Challenge, 32) || input.Code == "" || len(input.Code) > 32 {
			writeAPIError(w, 400, "invalid challenge fields")
			return
		}
		s.completeTOTP(w, r, input.Challenge, input.Code)
		return
	}
	input.Username = strings.TrimSpace(input.Username)
	var provider auth.Provider
	for _, p := range s.providers {
		if p.Method().ID == input.Provider {
			provider = p
			break
		}
	}
	if provider == nil || provider.Method().Form != "password" {
		writeAPIError(w, 401, "sign-in method unavailable")
		return
	}

	validAction := input.Action == "enroll" || (input.Action == "disable" && !s.config.Authentication.RequireTOTP)
	if input.Action != "" && !validAction {
		writeAPIError(w, 400, "invalid authenticator action")
		return
	}
	// A profile change reauthenticates the same account, even if another
	// tab has replaced the browser cookie since the dialog was opened.
	var profileCSRF, profileAccount string
	if input.Action != "" && (b != nil || r.Header.Get("X-NeoDSE-CSRF") != "") {
		current, err := s.authenticateRequest(r)
		if err != nil || current.profile == nil || current.profile.Provider != input.Provider || current.profile.Username != input.Username {
			writeAPIError(w, 401, "session changed, sign in again")
			return
		}
		profileCSRF, profileAccount = r.Header.Get("X-NeoDSE-CSRF"), current.ServiceAccountID
	}
	if input.Username == "" || len(input.Username) > 128 || input.Password == "" || len(input.Password) > 1024 || strings.ContainsAny(input.Username, "\r\n\x00") || strings.ContainsRune(input.Password, 0) {
		writeAPIError(w, 400, "invalid login fields")
		return
	}
	now := s.now()
	session, err := provider.Login(r.Context(), input.Credentials, now)
	if profileCSRF == "" && input.Provider == "local" && errors.Is(err, store.ErrNotFound) {
		digest := sha256.Sum256([]byte(input.Password))
		version, e := s.store.PendingLocal(r.Context(), input.Username, digest, now)
		if e == nil {
			challenge := identity.RandomHex(32)
			p := &pendingLogin{username: input.Username, provider: "local", action: input.Action, expires: now.Add(5 * time.Minute), setupVersion: version, setupDigest: digest}
			if !s.keepChallenge(sha256.Sum256([]byte(challenge)), p) {
				writeAPIError(w, 503, "sign in again")
				return
			}
			writeJSON(w, 202, map[string]any{"challenge": challenge, "password_change_required": true})
			return
		}
		err = e
	}
	var user auth.Identity
	if err == nil {
		user, err = session(r.Context(), now)
		if err == nil && profileCSRF != "" && user.AccountID != profileAccount {
			err = store.ErrNotFound
		}
	}
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, 503, "authentication unavailable")
			return
		}
		writeAPIError(w, 401, "invalid credentials or no access")
		return
	}
	s.startTOTP(w, r, &pendingLogin{
		authority: session, id: user.AccountID, provider: input.Provider,
		username: input.Username, action: input.Action, profileCSRF: profileCSRF, expires: s.now().Add(5 * time.Minute),
	})
}

// changePassword uses the authenticated profile as the only account selector.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, current, next string) {
	p, err := s.authenticateRequest(r)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, 503, "password change unavailable")
		return
	}
	if err != nil || p.profile == nil {
		writeAPIError(w, 401, "session expired, sign in again")
		return
	}
	browserAudit(w, p.ServiceAccountID, "change_password")
	if p.profile.Provider != "local" {
		writeAPIError(w, 403, "change your password through your directory service")
		return
	}
	if current == next {
		writeAPIError(w, 400, "choose a different password")
		return
	}
	ctx := r.Context()
	version, err := s.store.LoginLocal(ctx, p.profile.Username, current, s.now())
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, 400, "current password is incorrect")
		return
	}
	if err == nil {
		// Recheck the session after the potentially slow password verification.
		_, err = p.authority(ctx, s.now())
	}
	if err == nil {
		err = s.store.ChangeLocalPassword(ctx, p.ServiceAccountID, version, next, s.now())
	}
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, 401, "session changed, sign in again")
		return
	}
	if err != nil {
		writeAPIError(w, 503, "password change unavailable")
		return
	}
	s.retireLogins(p.ServiceAccountID)
	setBrowserCookie(w, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) completePassword(w http.ResponseWriter, r *http.Request, challenge, password string) {
	key := sha256.Sum256([]byte(challenge))
	s.browserMu.Lock()
	p := s.pendingLogins[key]
	delete(s.pendingLogins, key)
	s.browserMu.Unlock()
	now := s.now()
	if p == nil || p.setupVersion == "" || !now.Before(p.expires) {
		writeAPIError(w, 401, "password challenge expired, sign in again")
		return
	}
	err := s.store.FinishLocal(r.Context(), p.setupVersion, password, p.setupDigest, now)
	if err != nil {
		if errors.Is(err, store.ErrInvalidState) {
			writeAPIError(w, 400, "choose a different password and sign in again")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeAPIError(w, 401, "temporary password expired or replaced")
			return
		}
		writeAPIError(w, 503, "password change unavailable")
		return
	}
	p.authority = (auth.Local{Store: s.store}).Session(p.setupVersion)
	p.setupVersion, p.setupDigest = "", [32]byte{}
	user, err := p.authority(r.Context(), now)
	if err != nil {
		writeAPIError(w, 401, "sign in again")
		return
	}
	p.id = user.AccountID
	browserAudit(w, p.id, "set_password")
	p.expires = now.Add(5 * time.Minute)
	s.startTOTP(w, r, p)
}

func (s *Server) issueBrowserSession(w http.ResponseWriter, r *http.Request, session auth.Session, p *pendingLogin, recovery string) {
	now := s.now()
	b := &browserSession{accountID: p.id, csrf: identity.RandomHex(32), authority: session,
		profile: browserProfile{Username: p.username, Provider: p.provider, TOTPEnabled: p.sealed != nil}}
	secret := identity.RandomHex(32)
	b.expires = now.Add(time.Duration(s.config.Authentication.MaxMinutes) * time.Minute)
	b.idle = now.Add(s.idleTimeout())
	s.browserMu.Lock()
	for k, other := range s.browsers {
		if other.expired(now) {
			delete(s.browsers, k)
		}
	}
	delete(s.browsers, cookieKey(r))
	if len(s.browsers) >= 1024 {
		s.browserMu.Unlock()
		writeAPIError(w, 503, "session limit reached")
		return
	}
	s.browsers[sha256.Sum256([]byte(secret))] = b
	s.browserMu.Unlock()
	setBrowserCookie(w, secret, 0)
	if tracked, ok := w.(*statusWriter); ok && tracked.actor == "" {
		browserAudit(w, p.id, "login")
	}
	auditFields(w, "provider", p.provider)
	result := map[string]string{"csrf": b.csrf}
	if recovery != "" {
		result["recovery_code"] = recovery
	}
	writeJSON(w, 200, result)
}

func (s *Server) idleTimeout() time.Duration {
	return time.Duration(s.config.Authentication.IdleMinutes) * time.Minute
}

// Only explicit dashboard activity extends idle time. Polls and stream checks
// never count as interaction. A failed recheck retires the entire session.
func (s *Server) browserAuthority(key sessionKey) auth.Session {
	return func(ctx context.Context, now time.Time) (auth.Identity, error) {
		b := s.browserSession(key)
		if b == nil {
			return auth.Identity{}, store.ErrNotFound
		}
		user, err := b.authority(ctx, now)
		if err != nil {
			if ctx.Err() != nil {
				return auth.Identity{}, ctx.Err()
			}
			s.forgetBrowser(key)
			if !errors.Is(err, store.ErrNotFound) {
				return auth.Identity{}, store.ErrUnavailable
			}
			return auth.Identity{}, err
		}
		if s.browserSession(key) != b {
			return auth.Identity{}, store.ErrNotFound
		}
		return user, nil
	}
}
