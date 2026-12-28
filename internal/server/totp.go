// File purpose: Enforces a second factor after any interactive password provider.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"github.com/RealisLux/NeoDSE/internal/auth"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/store"
)

// A pending login has no dashboard access. Retain the provider's revocable
// authority, never the password or setup code.
type pendingLogin struct {
	setupVersion                   string
	setupDigest                    [32]byte
	authority                      auth.Session
	id, provider, username, action string
	profileCSRF                    string
	expires                        time.Time
	sealed                         []byte
	newSecret                      string
}

func (s *Server) startTOTP(w http.ResponseWriter, r *http.Request, p *pendingLogin) {
	sealed, err := s.store.TOTP(r.Context(), p.id)
	if err != nil {
		writeAPIError(w, 503, "authenticator unavailable")
		return
	}
	p.sealed = sealed
	if sealed == nil {
		if p.action == "disable" {
			writeAPIError(w, 400, "no authenticator is enrolled")
			return
		}
		if p.action != "enroll" && !s.config.Authentication.RequireTOTP {
			s.finishLogin(w, r, p, "")
			return
		}
	}
	s.challengeTOTP(w, p, sealed == nil)
}

func (s *Server) keepChallenge(key sessionKey, p *pendingLogin) bool {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	now := s.now()
	for k, other := range s.pendingLogins {
		if !now.Before(other.expires) {
			delete(s.pendingLogins, k)
		}
	}
	if len(s.pendingLogins) >= 256 || !now.Before(p.expires) {
		return false
	}
	s.pendingLogins[key] = p
	return true
}

// Take ownership before verifying a response. A failed TOTP attempt can only
// requeue this challenge within its original deadline and account rate limit.
func (s *Server) takeChallenge(key sessionKey) (*pendingLogin, time.Time) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	p, now := s.pendingLogins[key], s.now()
	delete(s.pendingLogins, key)
	if p == nil || !now.Before(p.expires) {
		return nil, now
	}
	return p, now
}

func (s *Server) challengeTOTP(w http.ResponseWriter, p *pendingLogin, enroll bool) {
	result := map[string]any{}
	if enroll {
		secret, qr, err := auth.NewTOTP(p.username)
		if err != nil {
			writeAPIError(w, 503, "authenticator setup unavailable")
			return
		}
		p.newSecret = secret
		result["totp_secret"], result["qr"] = secret, qr
	}
	s.issueChallenge(w, p, result)
}

func (s *Server) issueChallenge(w http.ResponseWriter, p *pendingLogin, result map[string]any) {
	challenge := identity.RandomHex(32)
	if !s.keepChallenge(sha256.Sum256([]byte(challenge)), p) {
		writeAPIError(w, 503, "sign in again")
		return
	}
	result["challenge"] = challenge
	writeJSON(w, 202, result)
}

func (s *Server) completeTOTP(w http.ResponseWriter, r *http.Request, challenge, code string) {
	key := sha256.Sum256([]byte(challenge))
	p, now := s.takeChallenge(key)
	if p == nil || p.setupVersion != "" {
		writeAPIError(w, 401, "challenge expired, sign in again")
		return
	}
	if p.profileCSRF != "" {
		b := s.browserSession(cookieKey(r))
		if b == nil || b.csrf != p.profileCSRF || r.Header.Get("X-NeoDSE-CSRF") != p.profileCSRF {
			writeAPIError(w, 401, "session changed, sign in again")
			return
		}
	}
	if !s.totpAttempts.allow(p.id, now, 5, 120) {
		writeAPIError(w, 429, "too many attempts, sign in again in a minute")
		return
	}
	ctx := r.Context()
	user, err := p.authority(ctx, now)
	if err != nil || user.AccountID != p.id {
		writeAPIError(w, 401, "sign in again")
		return
	}
	secret := p.newSecret
	if secret == "" {
		var recovery bool
		secret, recovery, err = auth.OpenTOTP(s.config.Authentication.TOTPKey, p.id, p.sealed, code)
		if err != nil {
			writeAPIError(w, 503, "authenticator unavailable")
			return
		}
		if recovery && p.action != "disable" {
			// Recovery can only replace an authenticator. The old enrollment
			// remains in force until the new seed is proved and saved atomically.
			s.challengeTOTP(w, p, true)
			return
		}
	}
	step, ok := auth.TOTPStep(secret, code, now)
	if !ok {
		if s.keepChallenge(key, p) {
			writeAPIError(w, 400, "invalid code, try again")
		} else {
			writeAPIError(w, 401, "sign in again")
		}
		return
	}
	var recovery string
	if p.newSecret != "" {
		var sealed []byte
		sealed, recovery, err = auth.SealTOTP(s.config.Authentication.TOTPKey, p.id, p.newSecret)
		if err == nil {
			err = s.store.SaveTOTP(ctx, p.id, p.sealed, sealed, step)
		}
		p.sealed = sealed
	} else {
		err = s.store.ConsumeTOTP(ctx, p.id, p.sealed, step)
		if err == nil && p.action == "enroll" {
			s.challengeTOTP(w, p, true)
			return
		}
		if err == nil && p.action == "disable" {
			err = s.store.RemoveTOTP(ctx, p.id, p.sealed)
			p.sealed = nil
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, 401, "code already used or enrollment changed, sign in again")
		return
	}
	if err != nil {
		writeAPIError(w, 503, "authenticator unavailable")
		return
	}
	if p.newSecret != "" || p.action == "disable" {
		if p.newSecret != "" {
			browserAudit(w, p.id, "enroll_totp")
		} else {
			browserAudit(w, p.id, "disable_totp")
		}
		s.retireLogins(p.id)
	}
	s.finishLogin(w, r, p, recovery)
}

// Removing old logins also prevents a dormant pre-enrollment cookie from
// becoming valid again if the user later disables their authenticator.
func (s *Server) retireLogins(id string) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	for key, b := range s.browsers {
		if b.accountID == id {
			delete(s.browsers, key)
		}
	}
	for key, p := range s.pendingLogins {
		if p.id == id {
			delete(s.pendingLogins, key)
		}
	}
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, p *pendingLogin, recovery string) {
	// Bind every password session, including unenrolled ones, to the current
	// enrollment. Replacing it also retires live streams on their next check.
	session, id, version := p.authority, p.id, p.sealed
	bound := func(ctx context.Context, now time.Time) (auth.Identity, error) {
		user, err := session(ctx, now)
		if err != nil {
			return auth.Identity{}, err
		}
		current, err := s.store.TOTP(ctx, id)
		if err != nil {
			return auth.Identity{}, err
		}
		if user.AccountID != id || !bytes.Equal(current, version) {
			return auth.Identity{}, store.ErrNotFound
		}
		return user, nil
	}
	s.issueBrowserSession(w, r, bound, p, recovery)
}
