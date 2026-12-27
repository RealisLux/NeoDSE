// File purpose: Verifies server setup, API route registration, centralized errors, authorization, and typed state responses.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/auth"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
	"go.yaml.in/yaml/v3"
)

// TestAPIDenialLogsRedactedOutcome verifies denied API outcomes use the shared logger.
func TestAPIDenialLogsRedactedOutcome(t *testing.T) {
	original := slog.Default()
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(original) })
	server := newServer(Config{}, "test")
	server.verbose = true
	request := httptest.NewRequest(http.MethodPost, testBase+"/agents/display-01/restart", nil)
	request = request.WithContext(context.WithValue(request.Context(), requestIDContextKey{}, "request-1"))
	server.logAPIOutcome(request, "account-1", http.StatusForbidden)
	logged := output.String()
	for _, value := range []string{"API audit", "actor_id=account-1", "result=denied", "request_id=request-1", "status=403"} {
		if !strings.Contains(logged, value) {
			t.Fatalf("log = %q, want %q", logged, value)
		}
	}
}

// TestServiceAccountNameConflictsReturnConflict verifies duplicate creates and
// renames produce an actionable conflict response through the authenticated API.
func TestServiceAccountNameConflictsReturnConflict(t *testing.T) {
	server := testServerWithAgents(t, Config{})
	handler, token := testAPI(t, server)
	input := serviceAccountInput{Name: "operator"}
	if _, _, err := server.createServiceAccount(context.Background(), input, false); err != nil {
		t.Fatal(err)
	}
	input.Name = "second operator"
	second, _, err := server.createServiceAccount(context.Background(), input, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/service-accounts"},
		{http.MethodPut, "/api/v1/service-accounts/" + second.ID},
	} {
		request := httptest.NewRequest(operation.method, operation.path,
			strings.NewReader(`{"name":"operator","global_roles":[],"no_expiry":true}`))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"conflict"`) {
			t.Fatalf("%s conflict status=%d body=%s", operation.method, response.Code, response.Body.String())
		}
	}
}

// TestServiceAccountNamesRejectNUL returns a client error before SQLite's
// NUL-terminated length checks can reject or truncate the apparent account name.
func TestServiceAccountNamesRejectNUL(t *testing.T) {
	server := testServerWithAgents(t, Config{})
	handler, token := testAPI(t, server)
	account, _, err := server.createServiceAccount(context.Background(), serviceAccountInput{Name: "operator"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/service-accounts"},
		{http.MethodPut, "/api/v1/service-accounts/" + account.ID},
	} {
		for _, name := range []string{`\u0000operator`, `operator\u0000suffix`} {
			request := httptest.NewRequest(operation.method, operation.path,
				strings.NewReader(`{"name":"`+name+`","global_roles":[]}`))
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("%s name=%s status=%d body=%s", operation.method, name, response.Code, response.Body.String())
			}
		}
	}
	stored, err := server.store.Account(context.Background(), account.ID)
	if err != nil || stored.Name != "operator" {
		t.Fatalf("rejected update changed the account: name=%q error=%v", stored.Name, err)
	}
}

// TestServiceAccountResponses checks global roles and expiry on each account route.
func TestServiceAccountResponses(t *testing.T) {
	server := testServerWithAgents(t, Config{})
	handler, token := testAPI(t, server)
	call := func(method, path, body string) string {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK && response.Code != http.StatusCreated {
			t.Fatalf("%s %s status=%d", method, path, response.Code)
		}
		return response.Body.String()
	}
	body := `{"name":"content","global_roles":[],"expires_at":"9999-01-01T01:00:00.123456789+01:00"}`
	created := call(http.MethodPost, "/api/v1/service-accounts", body)
	var creation struct {
		ServiceAccount struct {
			ID string `json:"id"`
		} `json:"service_account"`
	}
	if err := json.Unmarshal([]byte(created), &creation); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/service-accounts/" + creation.ServiceAccount.ID
	for name, response := range map[string]string{
		"create": created,
		"list":   call(http.MethodGet, "/api/v1/service-accounts", ""),
		"get":    call(http.MethodGet, path, ""),
		"update": call(http.MethodPut, path, body),
	} {
		if strings.Contains(response, `"agents"`) || !strings.Contains(response, `"global_roles"`) {
			t.Errorf("%s response does not report global identity", name)
		}
		if !strings.Contains(response, `"expires_at":"9999-01-01T00:00:00.123456789Z"`) {
			t.Errorf("%s response lost the account expiry precision", name)
		}
	}
}

// TestActiveAdministratorCannotRemoveItsOwnAccess keeps the signed-in
// administrator from disabling, demoting or setting an expiry on itself, while
// host-local recovery replaces credentials with a local administrator setup code.
func TestActiveAdministratorCannotRemoveItsOwnAccess(t *testing.T) {
	server := testServerWithAgents(t, Config{})
	handler, token := testAPI(t, server)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	var identity struct {
		ID string `json:"service_account_id"`
	}
	if err := json.Unmarshal(call(http.MethodGet, "/api/v1/session", "").Body.Bytes(), &identity); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	for name, body := range map[string]string{
		"extend":  `{"name":"test administrator","global_roles":["controller_admin"],"no_expiry":true}`,
		"disable": `{"name":"test administrator","global_roles":["controller_admin"],"disabled":true}`,
		"demote":  `{"name":"test administrator","global_roles":[]}`,
		"expire":  fmt.Sprintf(`{"name":"test administrator","global_roles":["controller_admin"],"expires_at":%q}`, expiry),
	} {
		if response := call(http.MethodPut, "/api/v1/service-accounts/"+identity.ID, body); response.Code != http.StatusConflict {
			t.Errorf("%s own account status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
	current, err := server.store.Account(t.Context(), identity.ID)
	if err != nil || current.ExpiresAt == nil {
		t.Fatal("administrator token missing default expiry", err)
	}
	edit := fmt.Sprintf(`{"name":"renamed administrator","global_roles":["controller_admin"],"expires_at":%q}`, current.ExpiresAt.Format(time.RFC3339Nano))
	if response := call(http.MethodPut, "/api/v1/service-accounts/"+identity.ID, edit); response.Code != http.StatusOK {
		t.Fatalf("permitted self-update status=%d body=%s", response.Code, response.Body.String())
	}
	account, recovered, err := server.store.RestoreAdministrator(context.Background(), "renamed administrator", time.Now().UTC())
	if err != nil || account.ID != identity.ID {
		t.Fatalf("recovery account=%#v error=%v", account, err)
	}
	if response := call(http.MethodGet, testBase+"/agents", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("token replaced by recovery still works: %d", response.Code)
	}
	token = recovered
	if response := call(http.MethodGet, testBase+"/agents", ""); response.Code != http.StatusUnauthorized || !account.Local {
		t.Fatalf("recovered code must not be a token, status=%d", response.Code)
	}
}

// TestAPIAuditLogLevels exercises request logging through configured levels and
// command-line overrides, including redaction and successful read suppression.
func TestAPIAuditLogLevels(t *testing.T) {
	base := testServerWithAgents(t, Config{})
	_, token := testAPI(t, base)
	previous := slog.Default()
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	defer slog.SetDefault(previous)
	for _, mode := range []struct {
		name  string
		level string
		args  []string
	}{
		{name: "default"},
		{name: "info", level: "info"},
		{name: "verbose", level: "verbose"},
		{name: "debug", level: "debug"},
		{name: "verbose flag", level: "info", args: []string{"--verbose"}},
		{name: "debug flag", level: "info", args: []string{"--debug"}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cfg := Config{}
			cfg.Server.LogLevel = mode.level
			options, err := parseServerRunOptions(mode.args)
			if err != nil {
				t.Fatal(err)
			}
			server := newConfiguredServer(cfg, "test", options)
			server.store = base.store
			for _, item := range []struct {
				method        string
				status        int
				authenticated bool
			}{
				{"POST", 201, true}, {"POST", 500, true},
				{"GET", 200, true}, {"HEAD", 200, true},
				{"GET", 403, true}, {"GET", 401, false},
			} {
				output.Reset()
				request := httptest.NewRequest(item.method, "/api/v1/test?secret=content-secret", strings.NewReader("content-secret"))
				request.Pattern = "/api/v1/test"
				if item.authenticated {
					request.Header.Set("Authorization", "Bearer "+token)
				}
				response := httptest.NewRecorder()
				server.authMiddleware(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(item.status) })(response, request)
				if response.Code != item.status {
					t.Fatalf("%s response status=%d, want %d", item.method, response.Code, item.status)
				}
				logged := output.String()
				wantLog := item.status >= 400 || item.method == "POST"
				if strings.Contains(logged, "API audit") != wantLog {
					t.Fatalf("%s status=%d audit=%q, want log=%t", item.method, item.status, logged, wantLog)
				}
				if wantLog && !strings.Contains(logged, fmt.Sprintf("status=%d", item.status)) {
					t.Fatalf("audit missing response status: %q", logged)
				}
				if strings.Contains(logged, token) || strings.Contains(logged, "content-secret") {
					t.Fatal("audit exposed credentials or content")
				}
			}
		})
	}
}

// TestUnauthenticatedAuditIsRateLimitedPerSource keeps requests without a valid
// token from flooding the journal while every source and suppression stays visible.
func TestUnauthenticatedAuditIsRateLimitedPerSource(t *testing.T) {
	server := testServerWithAgents(t, Config{})
	server.verbose = true
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	server.now = func() time.Time { return now }
	previous := slog.Default()
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	defer slog.SetDefault(previous)
	request := func(source string) {
		request := httptest.NewRequest(http.MethodGet, testBase+"/agents", nil)
		request.RemoteAddr = source + ":40000"
		request.Header.Set("Authorization", "Bearer nds_"+strings.Repeat("ab", 16)+"_"+strings.Repeat("cd", 32))
		server.authMiddleware(func(http.ResponseWriter, *http.Request) { t.Fatal("unauthenticated request reached its handler") })(httptest.NewRecorder(), request)
	}
	for range 3 {
		request("192.0.2.10")
	}
	request("192.0.2.11")
	if logged := output.String(); strings.Count(logged, "API audit") != 2 || !strings.Contains(logged, "source_address=192.0.2.11") {
		t.Fatalf("rate-limited audit = %q", logged)
	}
	output.Reset()
	now = now.Add(unauthenticatedAuditInterval)
	// Another source arriving first must not discard the pending count.
	request("192.0.2.11")
	request("192.0.2.10")
	if logged := output.String(); strings.Count(logged, "API audit") != 2 || !strings.Contains(logged, "suppressed=2") {
		t.Fatalf("next audit record did not report suppressed requests: %q", logged)
	}
}

// TestUnauthenticatedAuditTableEvictsOnlyWhenFull bounds tracked sources and
// admits a new source once older windows have expired.
func TestUnauthenticatedAuditTableEvictsOnlyWhenFull(t *testing.T) {
	server := testServerWithAgents(t, Config{})
	server.verbose = true
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	server.now = func() time.Time { return now }
	previous := slog.Default()
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	defer slog.SetDefault(previous)
	audit := func(source string) {
		request := httptest.NewRequest(http.MethodGet, testBase+"/agents", nil)
		request.RemoteAddr = source + ":40000"
		server.logUnauthenticatedOutcome(request, http.StatusUnauthorized)
	}
	for index := range unauthenticatedAuditSources {
		audit(fmt.Sprintf("10.0.%d.%d", index/256, index%256))
	}
	output.Reset()
	audit("192.0.2.20")
	if output.Len() != 0 || len(server.authFailures) != unauthenticatedAuditSources {
		t.Fatalf("full audit table admitted a new source: %q", output.String())
	}
	now = now.Add(unauthenticatedAuditInterval)
	audit("192.0.2.20")
	if !strings.Contains(output.String(), "source_address=192.0.2.20") || len(server.authFailures) != 1 {
		t.Fatalf("expired windows were not evicted for a new source: %q", output.String())
	}
}

// TestServerListenAddressesAlwaysIncludesLoopback verifies custom API listeners do not disconnect the local proxy backend.
func TestServerListenAddressesAlwaysIncludesLoopback(t *testing.T) {
	tests := []struct {
		name       string
		configured string
		want       []string
	}{
		{name: "default loopback", configured: "127.0.0.1:9000", want: []string{"127.0.0.1:9000"}},
		{name: "private interface", configured: "10.99.0.1:9000", want: []string{"10.99.0.1:9000", "127.0.0.1:9000"}},
		{name: "alternate loopback", configured: "127.0.0.2:8008", want: []string{"127.0.0.2:8008", "127.0.0.1:8008"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := serverListenAddresses(test.configured)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("serverListenAddresses(%q) = %v, want %v", test.configured, got, test.want)
			}
		})
	}
}

// TestServerDiagnosticLogLevels verifies server diagnostic log levels.
func TestServerDiagnosticLogLevels(t *testing.T) {
	var output bytes.Buffer
	originalOutput := log.Writer()
	originalFlags := log.Flags()
	originalPrefix := log.Prefix()
	log.SetOutput(&output)
	log.SetFlags(0)
	log.SetPrefix("")
	t.Cleanup(func() {
		log.SetOutput(originalOutput)
		log.SetFlags(originalFlags)
		log.SetPrefix(originalPrefix)
	})

	server := newServer(Config{}, "test")
	server.verbosef("verbose message")
	if output.Len() != 0 {
		t.Fatalf("info level emitted diagnostic output: %q", output.String())
	}
	server.verbose = true
	server.verbosef("verbose message")
	if got := output.String(); got != "verbose message\n" {
		t.Fatalf("verbose output = %q", got)
	}
	output.Reset()
	server.verbose = false
	server.debug = true
	server.verbosef("verbose message")
	if got := output.String(); got != "verbose message\n" {
		t.Fatalf("debug output = %q", got)
	}
}

// TestRunHelpDoesNotStartServer verifies run help does not start server.
func TestRunHelpDoesNotStartServer(t *testing.T) {
	if err := Run(context.Background(), []string{"-help"}, "test-version"); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("Run(-help) error = %v, want flag.ErrHelp", err)
	}
}

// TestPrincipalContextRejectsUntypedValues verifies authorization accepts only middleware identities.
func TestPrincipalContextRejectsUntypedValues(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	untyped := request.WithContext(context.WithValue(request.Context(), authorizationContextKey{}, "*"))
	if _, ok := principalFor(untyped); ok {
		t.Fatal("untyped authorization context was accepted")
	}
	want := Principal{ServiceAccountID: "account-01", Roles: map[Role]bool{RoleViewer: true}, TenantID: testTenant}
	typed := request.WithContext(context.WithValue(request.Context(), authorizationContextKey{}, want))
	got, ok := principalFor(typed)
	if !ok || got.ServiceAccountID != want.ServiceAccountID || got.TenantID != testTenant || !got.Roles[RoleViewer] {
		t.Fatalf("typed principal = %#v, accepted=%t", got, ok)
	}
}

// TestSecurityHeaders verifies security headers.
func TestSecurityHeaders(t *testing.T) {
	handler := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/openapi.yaml", nil))
	for header, want := range map[string]string{
		"Content-Security-Policy":      "frame-ancestors 'none'",
		"Strict-Transport-Security":    "max-age=31536000",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Permissions-Policy":           "camera=()",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
	} {
		if got := recorder.Header().Get(header); !strings.Contains(got, want) {
			t.Errorf("%s = %q; want substring %q", header, got, want)
		}
	}
}

// TestRouteRegistryContainsEveryDocumentedPath verifies route registry contains every documented path.
func TestRouteRegistryContainsEveryDocumentedPath(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	handler, token := testAPI(t, server)
	paths := []string{
		testBase + "/agents", testBase + "/agents/display-01", testBase + "/agents/display-01/state",
		testBase + "/agents/display-01/restart", testBase + "/agents/display-01/reboot", testBase + "/agents/display-01/shutdown",
		testBase + "/agents/display-01/proxy/revoke",
		testBase + "/agents/display-01/display/on", testBase + "/agents/display-01/display/mute", testBase + "/agents/display-01/display/volume",
		testBase + "/agents/display-01/playlist", testBase + "/agents/display-01/playlist/sync", testBase + "/agents/display-01/playlist/reload",
		testBase + "/agents/display-01/sound/info", testBase + "/agents/display-01/serial",
		testBase + "/agents/display-01/banner",
		testBase + "/agents/display-01/border",
		testBase + "/agents/broadcast/playlist", testBase + "/agents/broadcast/playlist/sync", testBase + "/agents/broadcast/playlist/reload",
		testBase + "/agents/broadcast/display/on", testBase + "/agents/broadcast/display/mute", testBase + "/agents/broadcast/display/volume",
		testBase + "/agents/broadcast/sound/info", testBase + "/agents/broadcast/serial",
		testBase + "/agents/broadcast/banner",
		testBase + "/agents/broadcast/border",
		testBase + "/events/event-1",
		testBase + "/agents/display-01/schedule",
		"/api/v1/service-accounts", "/api/v1/service-accounts/account-1", "/api/v1/service-accounts/account-1/rotate-token",
		testBase + "/system/status",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodOptions, path, nil)
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") == "" || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("route response status=%d allow=%q type=%q body=%s", response.Code, response.Header().Get("Allow"), response.Header().Get("Content-Type"), response.Body.String())
			}
		})
	}
}

// TestOpenAPIMethodsMatchRegisteredRoutes verifies open api methods match registered routes.
func TestOpenAPIMethodsMatchRegisteredRoutes(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "swagger", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(contents, &document); err != nil {
		t.Fatal(err)
	}
	server := testServerWithAgents(t, Config{}, "display-01")
	handler, token := testAPI(t, server)
	for template, operations := range document.Paths {
		path := strings.ReplaceAll(concreteOpenAPIPath(template), "{tenantId}", testTenant)
		routeHandler := handler
		if template == "/healthz" {
			routeHandler = server.controllerHandler()
		}
		methods := make([]string, 0, len(operations))
		for method := range operations {
			switch strings.ToLower(method) {
			case "get", "put", "post", "delete", "patch", "head":
				methods = append(methods, strings.ToUpper(method))
			}
		}
		sort.Strings(methods)
		t.Run(template, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodOptions, path, nil)
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			routeHandler.ServeHTTP(response, request)
			if response.Code != http.StatusMethodNotAllowed {
				t.Fatalf("OPTIONS %s status=%d body=%s", path, response.Code, response.Body.String())
			}
			if got, want := response.Header().Get("Allow"), strings.Join(methods, ", "); got != want {
				t.Fatalf("OPTIONS %s Allow=%q, OpenAPI methods=%q", path, got, want)
			}
		})
	}
}

// concreteOpenAPIPath converts documented variables to valid registered route examples.
func concreteOpenAPIPath(template string) string {
	path := strings.NewReplacer(
		"{agentId}", "display-01",
		"{eventId}", "event-01",
		"{accountId}", "account-01",
		"{state}", "on",
		"{profile}", "info",
	).Replace(template)
	operation := "restart"
	if strings.Contains(path, "/display/") {
		operation = "mute"
	}
	return strings.ReplaceAll(path, "{operation}", operation)
}

// TestBroadcastReloadUsesContentCapability verifies broadcast reload authorization.
func TestBroadcastReloadUsesContentCapability(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	var delivered []instruction.CommandType
	server.sendOverride = func(_ string, frame protocol.Frame) error {
		if frame.Type != "command" {
			t.Errorf("unexpected frame=%#v", frame)
		}
		var message protocol.Command
		if err := protocol.Decode(frame.Payload, &message); err != nil {
			return err
		}
		delivered = append(delivered, message.Command.Type())
		return nil
	}
	_, token, err := testOperator(t, server, "content operator", RoleContentManager)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server.registerAPIRoutes(mux)
	handler := requestIDMiddleware(mux)

	reload := httptest.NewRequest(http.MethodPost, testBase+"/agents/broadcast/playlist/reload", nil)
	reload.Header.Set("Authorization", "Bearer "+token)
	reloadResponse := httptest.NewRecorder()
	handler.ServeHTTP(reloadResponse, reload)
	server.dispatch.workers.Wait()
	if reloadResponse.Code != http.StatusAccepted {
		t.Fatalf("reload status=%d body=%s", reloadResponse.Code, reloadResponse.Body.String())
	}
	if !reflect.DeepEqual(delivered, []instruction.CommandType{instruction.CommandReload}) {
		t.Fatalf("broadcast commands=%#v", delivered)
	}

	restart := httptest.NewRequest(http.MethodPost, testBase+"/agents/broadcast/restart", nil)
	restart.Header.Set("Authorization", "Bearer "+token)
	restartResponse := httptest.NewRecorder()
	handler.ServeHTTP(restartResponse, restart)
	if restartResponse.Code != http.StatusNotFound {
		t.Fatalf("restart status=%d body=%s", restartResponse.Code, restartResponse.Body.String())
	}
}

// TestBannerRouteDispatchesTypedTransientCommand verifies the public banner contract.
func TestBannerRouteDispatchesTypedTransientCommand(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	var delivered protocol.Command
	server.sendOverride = func(agentID string, frame protocol.Frame) error {
		if agentID != "display-01" || frame.Type != "command" {
			t.Errorf("delivery agent=%q frame=%#v", agentID, frame)
		}
		if err := protocol.Decode(frame.Payload, &delivered); err != nil {
			return err
		}
		return nil
	}
	handler, token := testAPI(t, server)
	request := httptest.NewRequest(http.MethodPost, testBase+"/agents/display-01/banner",
		strings.NewReader(`{"message":"Maintenance soon","severity":"warning","duration_seconds":30}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	server.dispatch.workers.Wait()
	if response.Code != http.StatusAccepted {
		t.Fatalf("banner status=%d body=%s", response.Code, response.Body.String())
	}
	want := instruction.NewCommand(instruction.BannerCommand{Message: "Maintenance soon", Severity: instruction.BannerWarning, DurationSeconds: 30})
	if delivered.Command != want {
		t.Fatalf("banner command=%#v want=%#v", delivered.Command, want)
	}

	request = httptest.NewRequest(http.MethodPost, testBase+"/agents/display-01/banner",
		strings.NewReader(`{"message":"bad","severity":"error","duration_seconds":30}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	server.dispatch.workers.Wait()
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid banner status=%d body=%s", response.Code, response.Body.String())
	}
}

// TestPlaylistReloadRouteDispatchesTypedOnlineCommand verifies the public
// reload contract without mutating controller-authoritative playlist state.
func TestPlaylistReloadRouteDispatchesTypedOnlineCommand(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	var delivered protocol.Command
	server.sendOverride = func(agentID string, frame protocol.Frame) error {
		if agentID != "display-01" || frame.Type != "command" {
			t.Errorf("delivery agent=%q frame=%#v", agentID, frame)
		}
		if err := protocol.Decode(frame.Payload, &delivered); err != nil {
			return err
		}
		return nil
	}
	handler, token := testAPI(t, server)
	request := httptest.NewRequest(http.MethodPost, testBase+"/agents/display-01/playlist/reload", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	server.dispatch.workers.Wait()
	if response.Code != http.StatusAccepted {
		t.Fatalf("reload status=%d body=%s", response.Code, response.Body.String())
	}
	if delivered.Command.Type() != instruction.CommandReload {
		t.Fatalf("reload command=%#v", delivered.Command)
	}

	delete(server.sessions, "display-01")
	request = httptest.NewRequest(http.MethodPost, testBase+"/agents/display-01/playlist/reload", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	server.dispatch.workers.Wait()
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"agent_offline"`) {
		t.Fatalf("offline reload status=%d body=%s", response.Code, response.Body.String())
	}
}

// TestPlaylistSyncMarksTimingOnlyApplication verifies synchronization persists the
// authoritative clock without asking an active renderer to rebuild its views.
func TestPlaylistSyncMarksTimingOnlyApplication(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	var delivered protocol.DesiredState
	server.sendOverride = func(_ string, frame protocol.Frame) error {
		if frame.Type != "desired_state" {
			t.Errorf("frame type=%q", frame.Type)
		}
		return protocol.Decode(frame.Payload, &delivered)
	}
	handler, token := testAPI(t, server)
	request := httptest.NewRequest(http.MethodPut, testBase+"/agents/display-01/playlist",
		strings.NewReader(`{"urls":["https://example.test/display"]}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	before := time.Now().Unix()
	handler.ServeHTTP(response, request)
	server.dispatch.workers.Wait()
	if response.Code != http.StatusAccepted {
		t.Fatalf("playlist status=%d body=%s", response.Code, response.Body.String())
	}
	if start := delivered.State.Content.StartAt; start < before || start > time.Now().Unix() {
		t.Fatalf("unexpected immediate start for single page: %d", start)
	}

	request = httptest.NewRequest(http.MethodPost, testBase+"/agents/display-01/playlist/sync",
		strings.NewReader(`{"start_at":"2026-08-28T12:00"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	server.dispatch.workers.Wait()
	if response.Code != http.StatusAccepted {
		t.Fatalf("sync status=%d body=%s", response.Code, response.Body.String())
	}
	want := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.Local).Unix()
	if delivered.Apply != "playback" || delivered.State.Content.StartAt != want {
		t.Fatalf("sync desired state=%#v", delivered)
	}
}

// TestTypedPlaylistRouteUpdatesAuthoritativeState verifies typed playlist route updates authoritative state.
func TestTypedPlaylistRouteUpdatesAuthoritativeState(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	server.sendOverride = func(string, protocol.Frame) error { return nil }
	handler, token := testAPI(t, server)
	body := `{"urls":["https://example.test/display"],"proxy_allow":["https://example.test/assets/"],"start_at":1787929200}`
	request := httptest.NewRequest(http.MethodPut, testBase+"/agents/display-01/playlist", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("playlist status=%d body=%s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, testBase+"/agents/display-01/state", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("state status=%d body=%s", response.Code, response.Body.String())
	}
	var state struct {
		AgentID   string                   `json:"agent_id"`
		Revision  uint64                   `json:"revision"`
		Content   instruction.ContentState `json:"content"`
		UpdatedAt time.Time                `json:"updated_at"`
	}
	if err := json.NewDecoder(response.Body).Decode(&state); err != nil {
		t.Fatal(err)
	}
	if state.AgentID != "display-01" || state.Revision != 2 || state.Content.Mode != instruction.ContentPlaylist || state.Content.StartAt != 1787929200 {
		t.Fatalf("state response = %#v", state)
	}
}

// TestPlaylistIntervalRules verifies that a single page has no interval and that
// several pages need one of at least the minimum.
func TestPlaylistIntervalRules(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	sent := 0
	server.sendOverride = func(string, protocol.Frame) error { sent++; return nil }
	handler, token := testAPI(t, server)
	const single, several = `"https://example.test/a"`, `"https://example.test/a","https://example.test/b"`
	for _, test := range []struct {
		route    string
		urls     string
		interval int
		status   int
		message  string
	}{
		{testBase + "/agents/display-01/playlist", single, 0, http.StatusAccepted, ""},
		{testBase + "/agents/display-01/playlist", single, 30, http.StatusBadRequest, "single-page playlist has no interval"},
		{testBase + "/agents/display-01/playlist", several, 0, http.StatusBadRequest, "interval of 5-86400 seconds"},
		{testBase + "/agents/display-01/playlist", several, instruction.MinPlaylistInterval - 1, http.StatusBadRequest, "interval of 5-86400 seconds"},
		{testBase + "/agents/display-01/playlist", several, instruction.MinPlaylistInterval, http.StatusAccepted, ""},
		{testBase + "/agents/display-01/playlist", several, instruction.MaxPlaylistInterval, http.StatusAccepted, ""},
		{testBase + "/agents/broadcast/playlist", several, 4, http.StatusBadRequest, "interval of 5-86400 seconds"},
		{testBase + "/agents/broadcast/playlist", single, 30, http.StatusBadRequest, "single-page playlist has no interval"},
	} {
		body := fmt.Sprintf(`{"urls":[%s],"interval":%d}`, test.urls, test.interval)
		request := httptest.NewRequest(http.MethodPut, test.route, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		before := sent
		handler.ServeHTTP(response, request)
		server.dispatch.workers.Wait()
		if response.Code != test.status {
			t.Fatalf("%s urls=%s interval=%d status=%d body=%s", test.route, test.urls, test.interval, response.Code, response.Body.String())
		}
		if test.status == http.StatusBadRequest && (!strings.Contains(response.Body.String(), test.message) || sent != before) {
			t.Fatalf("%s urls=%s interval=%d body=%s sent=%d", test.route, test.urls, test.interval, response.Body.String(), sent-before)
		}
	}
}

// TestRouteRegistryCentralizesAuthenticationAndMethods verifies route registry centralizes authentication and methods.
func TestRouteRegistryCentralizesAuthenticationAndMethods(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	handler, _ := testAPI(t, server)
	request := httptest.NewRequest(http.MethodGet, testBase+"/agents", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", response.Code, response.Body.String())
	}
	var apiError map[string]string
	if err := json.NewDecoder(response.Body).Decode(&apiError); err != nil || apiError["request_id"] == "" {
		t.Fatalf("standard error=%#v decode_error=%v", apiError, err)
	}
}

// TestAgentRoutesReportMissingAgentsAndUnavailableStorage checks the 404 and
// 503 responses that the OpenAPI contract documents for agent-scoped routes.
func TestAgentRoutesReportMissingAgentsAndUnavailableStorage(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	handler, token := testAPI(t, server)
	operations := []struct{ method, operation, body string }{
		{http.MethodPost, "display/volume", `{"level":10}`},
		{http.MethodPost, "display/on", ""},
		{http.MethodPost, "sound/info", ""},
		{http.MethodPost, "serial", `{"command":"info"}`},
		{http.MethodPost, "banner", `{"message":"Notice","severity":"info","duration_seconds":5}`},
		{http.MethodPost, "border", `{"severity":"warning","duration_seconds":30}`},
		{http.MethodGet, "schedule", ""},
		{http.MethodDelete, "schedule", ""},
	}
	send := func(method, path, body string) int {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	for _, operation := range operations {
		if status := send(operation.method, testBase+"/agents/display-02/"+operation.operation, operation.body); status != http.StatusNotFound {
			t.Errorf("%s %s for an unprovisioned agent: status=%d, want 404", operation.method, operation.operation, status)
		}
	}
	if err := server.store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, operation := range operations {
		if status := send(operation.method, testBase+"/agents/display-01/"+operation.operation, operation.body); status != http.StatusServiceUnavailable {
			t.Errorf("%s %s without storage: status=%d, want 503", operation.method, operation.operation, status)
		}
	}
}

// TestAgentProjectionUsesSQLiteAndSessionAuthority verifies no live status mirror is required.
func TestAgentProjectionUsesSQLiteAndSessionAuthority(t *testing.T) {
	server := testServerWithAgents(t, Config{}, "display-01")
	now := time.Now().UTC()
	status := protocol.Status{
		Protocol: protocol.Version, AgentID: "display-01", FriendlyName: "Left lobby", Hostname: "display.local", Version: "1.0.0",
		Status: "online", StartedAt: now.Add(-time.Hour).Format(time.RFC3339), UptimeSeconds: 3600,
		Timestamp: now.Format(time.RFC3339Nano),
	}
	if err := server.store.SaveStatus(context.Background(), testTenant, status, now); err != nil {
		t.Fatal(err)
	}
	states, err := server.loadAgentStates(context.Background(), testTenant)
	if err != nil || len(states) != 1 || !states[0].IsAuthenticated || states[0].Status != "online" || states[0].Hostname != "display.local" || states[0].FriendlyName != "" {
		t.Fatalf("connected projection=%#v error=%v", states, err)
	}
	if err := server.store.SaveStatus(context.Background(), testTenant, status, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	states, err = server.loadAgentStates(context.Background(), testTenant)
	if err != nil || len(states) != 1 || states[0].IsAuthenticated || states[0].Status != "offline" {
		t.Fatalf("future status projection=%#v error=%v", states, err)
	}
	if err := server.store.SaveStatus(context.Background(), testTenant, status, now); err != nil {
		t.Fatal(err)
	}
	server.clearSession("display-01", server.sessions["display-01"])
	states, err = server.loadAgentStates(context.Background(), testTenant)
	if err != nil || len(states) != 1 || states[0].IsAuthenticated || states[0].Status != "offline" || states[0].Hostname != "display.local" {
		t.Fatalf("disconnected projection=%#v error=%v", states, err)
	}

}

// TestStrictJSONDecoderStandardizesBoundaryErrors verifies strict json decoder standardizes boundary errors.
func TestStrictJSONDecoderStandardizesBoundaryErrors(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		want        int
	}{
		{name: "valid", contentType: "application/json; charset=utf-8", body: `{"command":"status"}`, want: http.StatusOK},
		{name: "media type", contentType: "application/json; invalid", body: `{}`, want: http.StatusUnsupportedMediaType},
		{name: "unknown field", contentType: "application/json", body: `{"unknown":true}`, want: http.StatusBadRequest},
		{name: "trailing value", contentType: "application/json", body: `{"command":"status"}{}`, want: http.StatusBadRequest},
		{name: "null", contentType: "application/json", body: `null`, want: http.StatusBadRequest},
		{name: "array", contentType: "application/json", body: `[]`, want: http.StatusBadRequest},
		{name: "leading JSON whitespace", contentType: "application/json", body: " \t\r\n{}", want: http.StatusOK},
		{name: "leading Unicode whitespace", contentType: "application/json", body: "\u00a0{}", want: http.StatusBadRequest},
		{name: "trailing Unicode whitespace", contentType: "application/json", body: "{}\u00a0", want: http.StatusBadRequest},
		{name: "oversized trailing whitespace", contentType: "application/json", body: `{"command":"status"}` + strings.Repeat(" ", 1<<20), want: http.StatusRequestEntityTooLarge},
		{name: "oversized", contentType: "application/json", body: `{"command":"status","unknown":"` + strings.Repeat("a", 1<<20) + `"}`, want: http.StatusRequestEntityTooLarge},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.body))
			request.Header.Set("Content-Type", test.contentType)
			response := httptest.NewRecorder()
			var destination instruction.SerialCommand
			if decodeJSONBody(response, request, &destination) {
				response.WriteHeader(http.StatusOK)
			}
			if response.Code != test.want {
				t.Fatalf("status=%d, want=%d body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

const testTenant = "11111111111111111111111111111111"
const testBase = "/api/v1/tenants/" + testTenant

func testOperator(t *testing.T, s *Server, name string, role Role) (serviceAccount, string, error) {
	t.Helper()
	a, token, err := s.createServiceAccount(t.Context(), serviceAccountInput{Name: name}, false)
	if err == nil {
		err = s.store.ReplaceMembership(t.Context(), testTenant, a.ID, []string{string(role)}, store.MembershipAccess{Admin: true, Operators: true})
	}
	return a, token, err
}

// testDatabaseKey is the fixed database key shared by controller tests.
var testDatabaseKey = bytes.Repeat([]byte{0x24}, store.KeySize)

// testServerWithAgents creates an isolated store and installs deterministic authenticated sessions.
func testServerWithAgents(t *testing.T, cfg Config, agents ...string) *Server {
	t.Helper()
	if cfg.Server.Database == "" {
		cfg.Server.Database = filepath.Join(t.TempDir(), "controller.db")
	}
	server := newServer(cfg, "test")
	database, err := store.Create(context.Background(), cfg.Server.Database, testDatabaseKey)
	if err != nil {
		t.Fatal(err)
	}
	server.store = database
	server.providers, err = auth.Providers(cfg.Authentication, database, validTenantRole)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTenant(t.Context(), testTenant, "Test", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.dispatch.workers.Wait(); _ = server.store.Close() })
	for _, id := range agents {
		fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
		if err := enrollTestKey(t.Context(), server.store, id, fingerprint, false, time.Now()); err != nil {
			t.Fatal(err)
		}
		channelKey := bytes.Repeat([]byte{0xab}, 32)
		keys, err := keyderivation.DeriveSessionKeys(channelKey, id, strings.Repeat("11", 32), strings.Repeat("22", 32))
		if err != nil {
			t.Fatal(err)
		}
		server.sessions[id] = &agentSession{tenantID: testTenant, id: "test-session-" + id, credential: fingerprint, keys: keys}
	}
	return server
}

// testAPI grants the test administrator explicit operational and administration roles in testTenant.
func testAPI(t *testing.T, server *Server) (http.Handler, string) {
	t.Helper()
	account, token, err := server.createServiceAccount(context.Background(), serviceAccountInput{Name: "test administrator", GlobalRoles: globalRoles(true)}, false)
	if err == nil {
		err = server.store.ReplaceMembership(t.Context(), testTenant, account.ID, []string{"tenant_admin", "viewer", "support", "content_manager", "alert_operator", "system_operator", "cec_manager", "schedule_manager"}, store.MembershipAccess{Admin: true, Operators: true})
	}
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server.registerAPIRoutes(mux)
	return requestIDMiddleware(mux), token
}

func enrolledKey(t *testing.T, s *Server, id string) string {
	t.Helper()
	v, err := s.store.AgentKey(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func enrollTestKey(ctx context.Context, db *store.Store, id, fingerprint string, replace bool, now time.Time) error {
	return pairTestDevice(ctx, db, testTenant, id, fingerprint, replace, now)
}

func pairTestDevice(ctx context.Context, db *store.Store, tenant, id, fingerprint string, replace bool, now time.Time) error {
	code, request, err := db.RequestPairing(ctx, fingerprint, store.Pairing{Hostname: "test", Version: "test"}, now)
	if err != nil {
		return err
	}
	return db.ApprovePairing(ctx, store.Approval{TenantID: tenant, AgentID: id, Code: code, RequestID: request.RequestID, Replace: replace}, now)
}
