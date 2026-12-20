// File purpose: Verifies password and directory sign-in with a second factor.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/auth"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/pquerna/otp/totp"
)

type challengeResponse struct {
	Challenge string
	Secret    string `json:"totp_secret"`
	QR        string
	Recovery  string `json:"recovery_code"`
}

func (b *testBrowser) challenge(body string, enrolling bool) challengeResponse {
	b.t.Helper()
	var result challengeResponse
	raw := b.call("POST", authPath, body, 202)
	if json.Unmarshal([]byte(raw), &result) != nil || len(result.Challenge) != 64 || (result.Secret != "") != enrolling || (result.QR != "") != enrolling || result.Recovery != "" {
		b.t.Fatal("invalid challenge response")
	}
	return result
}

func (c challengeResponse) answer(code string) string {
	return `{"challenge":"` + c.Challenge + `","code":"` + code + `"}`
}

func (c challengeResponse) otp(t *testing.T, now time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(c.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func (b *testBrowser) confirm(c challengeResponse, now time.Time) string {
	b.t.Helper()
	var result challengeResponse
	raw := b.call("POST", authPath, c.answer(c.otp(b.t, now)), 200)
	if json.Unmarshal([]byte(raw), &result) != nil || len(result.Recovery) != 32 || result.Secret != "" {
		b.t.Fatal("missing recovery code or leaked secret")
	}
	return result.Recovery
}

func TestTOTPRequiredLocal(t *testing.T) {
	cfg := Config{}
	cfg.Authentication.TOTPKey = strings.Repeat("1a", 32)
	cfg.Authentication.RequireTOTP = true
	s := testServerWithAgents(t, cfg)
	now := time.Now()
	s.now = func() time.Time { return now }
	b := testBrowser{t: t, mux: s.controllerHandler()}
	admin, request := tenantAPI(t, s)
	request(admin, "GET", "/api/v1/session", "", 200, nil)
	discovery := b.call("GET", authPath, "", 200)
	if !strings.Contains(discovery, `"require_totp":true`) || strings.Contains(discovery, "token") {
		t.Fatal(discovery)
	}
	b.call("POST", authPath, `{"provider":"token","password":"`+admin+`"}`, 401)
	account, code, err := s.store.CreateAccount(t.Context(), store.AccountInput{Name: "user", Local: true}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	const login = `{"provider":"local","username":"user","password":"valid password for user"}`
	setup := func(code string) string {
		return b.change("user", code, "valid password for user")
	}
	c := b.challenge(setup(code), true)
	b.call("GET", "/api/v1/session", "", 401)
	b.call("POST", authPath, c.answer("wrong"), 400)
	b.confirm(c, now)
	b.call("GET", "/api/v1/session", "", 200)
	b.call("POST", authPath, c.answer(c.otp(t, now)), 401)
	b.call("POST", authPath, strings.Replace(login, "{", `{"totp_action":"disable",`, 1), 400)
	next := b.challenge(login, false)
	b.call("POST", authPath, next.answer(c.otp(t, now)), 401)
	now = now.Add(time.Minute)
	next = b.challenge(login, false)
	code, err = s.store.ResetLocal(t.Context(), account.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	b.call("POST", authPath, next.answer(c.otp(t, now)), 401)
	reset := b.challenge(setup(code), false)
	b.call("POST", authPath, reset.answer(c.otp(t, now)), 200)
	b.call("GET", "/api/v1/session", "", 200)
}

const externalLogin = `{"provider":"example","username":"person","password":"valid"}`

func TestTOTPOptionalProvider(t *testing.T) {
	cfg := Config{}
	cfg.Authentication.TOTPKey = strings.Repeat("ab", 32)
	s := testServerWithAgents(t, cfg, "screen")
	now := time.Now()
	s.now = func() time.Time { return now }
	user := auth.Identity{Authentication: store.Authentication{AccountID: "external-1"}, Grants: map[string][]string{testTenant: {"viewer"}}}
	s.providers = []auth.Provider{exampleProvider{func(context.Context, time.Time) (auth.Identity, error) { return user, nil }}}
	old := testBrowser{t: t, mux: s.controllerHandler()}
	old.call("POST", authPath, externalLogin, 200)
	dormant := testBrowser{t: t, mux: old.mux}
	dormant.call("POST", authPath, externalLogin, 200)
	b := testBrowser{t: t, mux: old.mux}
	enroll := strings.Replace(externalLogin, "{", `{"totp_action":"enroll",`, 1)
	b.call("POST", authPath, externalLogin, 200)
	checkProfile := func(enabled bool) {
		t.Helper()
		var state struct{ Profile browserProfile }
		body := b.call("GET", "/api/v1/session", "", 200)
		if json.Unmarshal([]byte(body), &state) != nil || state.Profile != (browserProfile{Username: "person", Provider: "example", TOTPEnabled: enabled}) {
			t.Fatal("wrong browser profile", body)
		}
	}
	checkProfile(false)
	b.call("POST", authPath, enroll, 401, "X-NeoDSE-CSRF", "other")
	b.call("POST", authPath, strings.Replace(enroll, "person", "another", 1), 401)
	b.call("POST", authPath, strings.Replace(enroll, "valid", "wrong", 1), 401)
	c := b.challenge(enroll, true)
	old.call("POST", authPath, c.answer(c.otp(t, now)), 401)
	c = b.challenge(enroll, true)
	recovery := b.confirm(c, now)
	checkProfile(true)
	old.call("GET", "/api/v1/session", "", 401)
	b.call("GET", testBase+"/agents", "", 200)
	b.call("GET", testBase+"/inventory", "", 403)
	now = now.Add(time.Minute)
	replace := old.challenge(externalLogin, false)
	replacement := old.challenge(replace.answer(recovery), true)
	b.call("GET", "/api/v1/session", "", 200)
	if old.confirm(replacement, now) == recovery {
		t.Fatal("recovery code reused")
	}
	b.call("GET", "/api/v1/session", "", 401)
	now = now.Add(time.Minute)
	next := b.challenge(externalLogin, false)
	b.call("POST", authPath, next.answer(recovery), 400)
	b.call("POST", authPath, next.answer(replacement.otp(t, now)), 200)
	now = now.Add(time.Minute)
	current := b.challenge(enroll, false)
	updated := b.challenge(current.answer(replacement.otp(t, now)), true)
	b.confirm(updated, now)
	checkProfile(true)
	now = now.Add(time.Minute)
	disable := b.challenge(strings.Replace(externalLogin, "{", `{"totp_action":"disable",`, 1), false)
	b.call("POST", authPath, disable.answer(updated.otp(t, now)), 200)
	checkProfile(false)
	dormant.call("GET", "/api/v1/session", "", 401)
	b.call("POST", authPath, externalLogin, 200)
}

func TestTOTPChallengeLimits(t *testing.T) {
	cfg := Config{}
	cfg.Authentication.TOTPKey = strings.Repeat("ab", 32)
	cfg.Authentication.RequireTOTP = true
	s := testServerWithAgents(t, cfg)
	now := time.Now()
	s.now = func() time.Time { return now }
	user := auth.Identity{Authentication: store.Authentication{AccountID: "external-1"}}
	s.providers = []auth.Provider{exampleProvider{func(context.Context, time.Time) (auth.Identity, error) { return user, nil }}}
	b := testBrowser{t: t, mux: s.controllerHandler()}
	c := b.challenge(externalLogin, true)
	now = now.Add(5 * time.Minute)
	b.call("POST", authPath, c.answer(c.otp(t, now)), 401)
	c = b.challenge(externalLogin, true)
	for range 5 {
		b.call("POST", authPath, c.answer("invalid"), 400)
	}
	c = b.challenge(externalLogin, true)
	b.call("POST", authPath, c.answer(c.otp(t, now)), 429)
	now = now.Add(time.Minute)
	c = b.challenge(externalLogin, true)
	b.confirm(c, now)
	next := b.challenge(externalLogin, false)
	s.config.Authentication.TOTPKey = strings.Repeat("cd", 32)
	b.call("POST", authPath, next.answer(c.otp(t, now)), 503)
}
