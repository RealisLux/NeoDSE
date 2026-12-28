// File purpose: Exercises the provider boundary, session lifecycle and tenant checks.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/auth"
	"github.com/RealisLux/NeoDSE/internal/store"
)

const authPath = "/api/v1/auth/session"

type testBrowser struct {
	t      *testing.T
	mux    http.Handler
	cookie *http.Cookie
	csrf   string
}

func (b *testBrowser) call(method, path, body string, want int, headers ...string) string {
	b.t.Helper()
	r := httptest.NewRequest(method, "https://controller.test"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-NeoDSE-Browser", "1")
	if b.cookie != nil {
		r.AddCookie(b.cookie)
		r.Header.Set("X-NeoDSE-CSRF", b.csrf)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	b.mux.ServeHTTP(w, r)
	if w.Code != want {
		b.t.Fatalf("%s %s got %d want %d", method, path, w.Code, want)
	}
	if w.Code == 202 && path == authPath && (w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), `"csrf"`)) {
		b.t.Fatal("challenge issued a session before verification")
	}
	if method == "POST" && path == authPath && w.Code == 200 {
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			b.t.Fatal("missing session cookie")
		}
		c := cookies[0]
		if c.Name != browserCookie || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
			b.t.Fatal("unsafe session cookie")
		}
		var state struct{ CSRF string }
		if json.Unmarshal(w.Body.Bytes(), &state) != nil || state.CSRF == "" || strings.Contains(w.Body.String(), c.Value) {
			b.t.Fatal("bad session response")
		}
		b.cookie, b.csrf = c, state.CSRF
	}
	return w.Body.String()
}

func (b *testBrowser) change(name, code, password string) string {
	b.t.Helper()
	var step struct {
		Challenge string
		Required  bool `json:"password_change_required"`
	}
	raw := b.call("POST", authPath, `{"provider":"local","username":"`+name+`","password":"`+code+`"}`, 202)
	if json.Unmarshal([]byte(raw), &step) != nil || !step.Required || len(step.Challenge) != 64 {
		b.t.Fatal("password challenge missing")
	}
	return `{"challenge":"` + step.Challenge + `","new_password":"` + password + `"}`
}

func TestLoginBodyLimit(t *testing.T) {
	b := testBrowser{t: t, mux: testServerWithAgents(t, Config{}).controllerHandler()}
	body := "{}" + strings.Repeat(" ", (16<<10)-2)
	b.call("POST", authPath, body, 401)
	if reply := b.call("POST", authPath, body+" ", 413); !strings.Contains(reply, "16 KiB") {
		t.Fatal(reply)
	}
}

func TestLocalBrowserSession(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "screen")
	admin, request := tenantAPI(t, s)
	var created struct {
		Account serviceAccount `json:"service_account"`
		Code    string         `json:"temporary_password"`
		Token   string         `json:"token"`
	}
	request(admin, "POST", "/api/v1/service-accounts", `{"name":"operator","local":true}`, 201, &created)
	if !created.Account.Local || created.Code == "" || created.Token != "" {
		t.Fatal("wrong credential type")
	}
	path := "/api/v1/service-accounts/" + created.Account.ID
	request(admin, "POST", path+"/rotate-token", "", 404, nil)
	request(admin, "PUT", testBase+"/members/"+created.Account.ID, `{"roles":["viewer"]}`, 204, nil)
	b := testBrowser{t: t, mux: s.controllerHandler()}
	if strings.Contains(b.call("GET", authPath, "", 200), "ldap") {
		t.Fatal("LDAP enabled by default")
	}
	login := `{"provider":"local","username":"operator","password":"a long test passphrase"}`
	if len(created.Code) != 24 {
		t.Fatal("invalid temporary password length")
	}
	setup := b.change("operator", created.Code, "a long test passphrase")
	b.call("POST", authPath, setup, 403, "Origin", "https://wrong.test")
	b.call("POST", authPath, setup, 403, "X-NeoDSE-Browser", "")
	b.call("POST", authPath, strings.Replace(setup, "a long test passphrase", "short", 1), 400)
	b.call("POST", authPath, setup, 200)
	b.call("POST", authPath, setup, 401)
	b.call("GET", testBase+"/agents", "", 401, "X-NeoDSE-CSRF", "")
	b.call("GET", testBase+"/agents", "", 401, "Authorization", "Bearer invalid")
	b.call("GET", testBase+"/agents", "", 200)
	// The session sees membership changes on the next request. Capture and
	// diagnostics require their own grant, even for a host operator.
	for _, role := range []string{"alert_operator", "system_operator", "content_manager", "support", "viewer", "schedule_manager"} {
		request(admin, "PUT", testBase+"/members/"+created.Account.ID, `{"roles":["`+role+`"]}`, 204, nil)
		for _, gate := range []struct{ path, grant string }{
			{"/display/stream", "viewer"}, {"/diagnostics", "support"}, {"/state", "content_manager"}, {"/schedule", "schedule_manager"},
		} {
			if role != gate.grant {
				b.call("GET", testBase+"/agents/screen"+gate.path, "", 403)
			}
		}
		if role != "system_operator" {
			b.call("POST", testBase+"/agents/screen/reboot", "", 403)
		}
	}
	b.call("GET", "/api/v1/service-accounts", "", 403)
	b.call("DELETE", authPath, "", 401, "X-NeoDSE-CSRF", "wrong")
	b.call("DELETE", authPath, "", 204)
	b.call("GET", testBase+"/agents", "", 401)
	b.call("POST", authPath, strings.Replace(login, "passphrase", "password", 1), 401)
	b.call("POST", authPath, login, 200)
	request(admin, "DELETE", testBase+"/members/"+created.Account.ID, "", 204, nil)
	b.call("GET", testBase+"/agents", "", 404)
	request(admin, "POST", path+"/reset-password", "", 200, nil)
	b.call("GET", "/api/v1/session", "", 401)
	b.call("POST", authPath, login, 401)
}

func TestProfilePasswordChange(t *testing.T) {
	cfg := Config{}
	cfg.Authentication.TOTPKey = strings.Repeat("1a", 32)
	cfg.Authentication.RequireTOTP = true
	s := testServerWithAgents(t, cfg)
	now := time.Now()
	s.now = func() time.Time { return now }
	_, temporary, err := s.store.CreateAccount(t.Context(), store.AccountInput{Name: "user", Local: true}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	b := testBrowser{t: t, mux: s.controllerHandler()}
	other := testBrowser{t: t, mux: b.mux}
	const login = `{"provider":"local","username":"user","password":"current password"}`
	const change = `{"current_password":"current password","new_password":"different password"}`
	b.call("POST", authPath, change, 401)
	c := b.challenge(b.change("user", temporary, "current password"), true)
	b.confirm(c, now)
	now = now.Add(time.Minute)
	signIn := other.challenge(login, false)
	other.call("POST", authPath, signIn.answer(c.otp(t, now)), 200)
	pending := other.challenge(login, false)
	b.call("POST", authPath, change, 401, "X-NeoDSE-CSRF", other.csrf)
	b.call("POST", authPath, change, 403, "Origin", "https://wrong.test")
	b.call("POST", authPath, change, 403, "Authorization", "Bearer invalid")
	b.call("POST", authPath, strings.Replace(change, "{", `{"username":"other",`, 1), 400)
	b.call("POST", authPath, strings.Replace(change, "{", `{"challenge":"`+pending.Challenge+`",`, 1), 400)
	for _, invalid := range []string{"current password", strings.Repeat("é", 14), strings.Repeat("a", 1025)} {
		b.call("POST", authPath, strings.Replace(change, "different password", invalid, 1), 400)
	}
	b.call("POST", authPath, strings.Replace(change, "current password", "wrong", 1), 400)
	b.call("GET", "/api/v1/session", "", 200)
	now = now.Add(time.Minute)
	b.call("POST", authPath, change, 204)
	b.call("GET", "/api/v1/session", "", 401)
	other.call("GET", "/api/v1/session", "", 401)
	other.call("POST", authPath, pending.answer(c.otp(t, now)), 401)
	b.call("POST", authPath, login, 401)
	fresh := b.challenge(strings.Replace(login, "current password", "different password", 1), false)
	b.call("POST", authPath, fresh.answer(c.otp(t, now)), 200)
	b.call("GET", "/api/v1/session", "", 200)
}

func TestLocalProfileAfterRename(t *testing.T) {
	cfg := Config{}
	cfg.Authentication.TOTPKey = strings.Repeat("1a", 32)
	s := testServerWithAgents(t, cfg)
	now := time.Now()
	s.now = func() time.Time { return now }
	account, temporary, err := s.store.CreateAccount(t.Context(), store.AccountInput{Name: "first", Local: true}, false, now)
	if err != nil {
		t.Fatal(err)
	}
	b := testBrowser{t: t, mux: s.controllerHandler()}
	b.call("POST", authPath, b.change("first", temporary, "a long test password"), 200)
	if _, err := s.store.ReplaceAccount(t.Context(), account.ID, store.AccountInput{Name: "renamed"}, now); err != nil {
		t.Fatal(err)
	}
	var state struct{ Profile browserProfile }
	body := b.call("GET", "/api/v1/session", "", 200)
	if json.Unmarshal([]byte(body), &state) != nil || state.Profile.Username != "renamed" || state.Profile.Provider != "local" {
		t.Fatal("wrong profile after rename", body)
	}
	const enroll = `{"provider":"local","username":"renamed","password":"a long test password","totp_action":"enroll"}`
	b.call("POST", authPath, enroll, 401, "X-NeoDSE-CSRF", "")
	b.confirm(b.challenge(enroll, true), now)
}

type exampleProvider struct{ current auth.Session }

func (exampleProvider) Method() auth.Method {
	return auth.Method{ID: "example", Label: "Example", Form: "password"}
}
func (p exampleProvider) Login(_ context.Context, c auth.Credentials, _ time.Time) (auth.Session, error) {
	if c.Password != "valid" {
		return nil, store.ErrNotFound
	}
	return p.current, nil
}

func TestProviderDiscoveryAndRevocation(t *testing.T) {
	cfg := Config{}
	s := testServerWithAgents(t, cfg, "screen")
	const other = "22222222222222222222222222222222"
	if err := s.store.CreateTenant(t.Context(), other, "Other", "", s.now()); err != nil {
		t.Fatal(err)
	}
	user := auth.Identity{Authentication: store.Authentication{AccountID: "external-1"}, Grants: map[string][]string{testTenant: {"viewer"}}}
	var denied error
	s.providers = []auth.Provider{exampleProvider{func(context.Context, time.Time) (auth.Identity, error) { return user, denied }}}
	b := testBrowser{t: t, mux: s.controllerHandler()}
	discovery := b.call("GET", authPath, "", 200)
	if !strings.Contains(discovery, "example") || strings.Contains(discovery, "token") || strings.Contains(discovery, "local") {
		t.Fatal(discovery)
	}
	login := `{"provider":"example","username":"person","password":"valid"}`
	b.call("POST", authPath, strings.Replace(login, "example", "local", 1), 401)
	b.call("POST", authPath, login, 200)
	b.call("POST", authPath, `{"current_password":"valid","new_password":"different password"}`, 403)
	visible := b.call("GET", "/api/v1/session", "", 200)
	if strings.Contains(visible, other) || !strings.Contains(visible, testTenant) {
		t.Fatal(visible)
	}
	b.call("GET", "/api/v1/tenants/"+other, "", 404)
	b.call("GET", testBase+"/agents", "", 200)
	b.call("GET", testBase+"/inventory", "", 403)
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(b.cookie)
	authority := s.browserAuthority(cookieKey(r))
	if !s.streamAuthorized(t.Context(), authority, "screen", s.sessions["screen"], capView) {
		t.Fatal("viewer rejected")
	}
	user.Grants = map[string][]string{testTenant: {"tenant_admin"}}
	b.call("GET", testBase+"/agents", "", 403)
	b.call("GET", testBase+"/inventory", "", 200)
	if s.streamAuthorized(t.Context(), authority, "screen", s.sessions["screen"], capView) {
		t.Fatal("stream survived removal")
	}
	user.ControllerAdmin = true
	b.call("GET", "/api/v1/service-accounts", "", 200)
	b.call("GET", "/api/v1/tenants/"+other+"/agents", "", 403)
	denied = store.ErrUnavailable
	b.call("GET", "/api/v1/session", "", 503)
	denied = nil
	b.call("GET", "/api/v1/session", "", 401)
}

func TestBrowserPasswordTimeouts(t *testing.T) {
	s := testServerWithAgents(t, Config{})
	now := time.Now()
	s.now = func() time.Time { return now }
	account, token, err := s.createServiceAccount(t.Context(), serviceAccountInput{Name: "user", Local: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	login := `{"provider":"local","username":"user","password":"another valid password"}`
	b := testBrowser{t: t, mux: s.controllerHandler()}
	b.call("POST", authPath, `{"provider":"token","password":"bad"}`, 401)
	b.call("POST", authPath, b.change("user", token, "another valid password"), 200)
	now = now.Add(20 * time.Minute)
	b.call("GET", "/api/v1/session", "", 200)
	now = now.Add(10 * time.Minute)
	b.call("GET", "/api/v1/session", "", 401)
	b.call("POST", authPath, login, 200)
	for range 23 {
		now = now.Add(20 * time.Minute)
		b.call("GET", "/api/v1/session", "", 200, "X-NeoDSE-Activity", "1")
	}
	now = now.Add(20 * time.Minute)
	b.call("GET", "/api/v1/session", "", 401)
	b.call("POST", authPath, login, 200)
	if _, err := s.store.ResetLocal(t.Context(), account.ID, now); err != nil {
		t.Fatal(err)
	}
	b.call("GET", "/api/v1/session", "", 401)
}

func TestTemporaryPasswordResetRetiresChallenge(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "screen")
	admin, request := tenantAPI(t, s)
	b := testBrowser{t: t, mux: s.controllerHandler()}
	b.call("POST", authPath, `{"provider":"token","username":"admin","password":"`+admin+`"}`, 401)
	var created struct {
		Account serviceAccount `json:"service_account"`
		Code    string         `json:"temporary_password"`
	}
	request(admin, "POST", "/api/v1/service-accounts", `{"name":"operator","local":true}`, 201, &created)
	pending := b.change("operator", created.Code, "a long test passphrase")
	var reset struct {
		Code string `json:"temporary_password"`
	}
	request(admin, "POST", "/api/v1/service-accounts/"+created.Account.ID+"/reset-password", "", 200, &reset)
	b.call("POST", authPath, pending, 401)
	b.call("POST", authPath, b.change("operator", reset.Code, reset.Code), 400)
	b.call("POST", authPath, b.change("operator", reset.Code, "a different long test password"), 200)
}
