// File purpose: Verifies tenant discovery, authorization and isolation across controller routes.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
)

func tenantAPI(t *testing.T, s *Server) (string, func(string, string, string, string, int, any)) {
	t.Helper()
	mux, admin := testAPI(t, s)
	request := func(token, method, path, body string, want int, out any) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d: %s", method, path, w.Code, want, w.Body)
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	return admin, request
}

func TestTenantBoundaries(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "alpha")
	admin, request := tenantAPI(t, s)
	var other store.Tenant
	request(admin, "POST", "/api/v1/tenants", `{"name":"Second"}`, 201, &other)
	otherBase := "/api/v1/tenants/" + other.ID
	request(admin, "PUT", otherBase, `{"name":"Renamed"}`, 200, &other)
	if other.Name != "Renamed" {
		t.Fatal(other)
	}
	request(admin, "POST", "/api/v1/tenants", `{"name":"Renamed"}`, 409, nil)
	ctx, now := t.Context(), time.Now()
	if err := pairTestDevice(ctx, s.store, other.ID, "beta", strings.Repeat("a", 64), false, now); err != nil {
		t.Fatal(err)
	}
	request(admin, "DELETE", otherBase, "", 409, nil)

	a, operator, err := s.createServiceAccount(ctx, serviceAccountInput{Name: "Operator"}, false)
	if err != nil {
		t.Fatal(err)
	}
	var session struct {
		Administrator bool           `json:"is_administrator"`
		Tenants       []store.Tenant `json:"tenants"`
	}
	request(operator, "GET", "/api/v1/session", "", 200, &session)
	if session.Administrator || session.Tenants == nil || len(session.Tenants) != 0 {
		t.Fatal(session)
	}
	request(operator, "GET", testBase+"/agents", "", 404, nil)
	request(operator, "POST", "/api/v1/tenants", `{"name":"Third"}`, 403, nil)
	request(admin, "POST", "/api/v1/service-accounts", `{"name":"legacy","all_agents":true}`, 400, nil)
	grant := testBase + "/members/" + a.ID
	request(admin, "PUT", grant, `{"roles":["administrator"]}`, 400, nil)
	request(admin, "PUT", grant, `{"roles":["viewer","viewer"]}`, 400, nil)
	request(admin, "PUT", grant, `{"roles":["content_manager"]}`, 204, nil)
	request(operator, "GET", otherBase+"/system/status", "", 404, nil)
	request(operator, "GET", testBase+"/members", "", 403, nil)
	request(operator, "DELETE", grant, "", 403, nil)
	request(admin, "PUT", otherBase+"/members/"+a.ID, `{"roles":["viewer"]}`, 204, nil)
	request(operator, "GET", "/api/v1/session", "", 200, &session)
	if session.Administrator || len(session.Tenants) != 2 {
		t.Fatal(session)
	}
	for _, tenant := range session.Tenants {
		want := "viewer"
		if tenant.ID == testTenant {
			want = "content_manager"
		}
		if tenant.AgentCount != 1 || len(tenant.Roles) != 1 || tenant.Roles[0] != want {
			t.Fatal(tenant)
		}
	}
	var members []store.Membership
	request(admin, "GET", otherBase+"/members", "", 200, &members)
	if len(members) != 1 || members[0].AccountID != a.ID {
		t.Fatal(members)
	}
	request(operator, "GET", otherBase+"/agents/beta", "", 200, nil)
	request(operator, "POST", otherBase+"/agents/broadcast/playlist/reload", "", 403, nil)
	request(operator, "POST", testBase+"/agents/alpha/schedules", "{}", 403, nil)
	request(admin, "POST", "/api/v1/agents/broadcast/playlist/reload", "", 404, nil)
	request(admin, "GET", "/api/v1/agents", "", 404, nil)
	request(admin, "GET", "/api/v1/tenants/all/agents", "", 404, nil)
	s.sendOverride = func(id string, _ protocol.Frame) error {
		if id != "alpha" {
			t.Fatalf("delivery escaped tenant to %q", id)
		}
		return nil
	}
	for _, token := range []string{admin, operator} {
		var agents []agentResponse
		request(token, "GET", testBase+"/agents", "", 200, &agents)
		if len(agents) != 1 || agents[0].AgentID != "alpha" {
			t.Fatal(agents)
		}
		for _, suffix := range []string{"", "/state", "/schedules", "/display/stream", "/display/status"} {
			request(token, "GET", testBase+"/agents/beta"+suffix, "", 404, nil)
		}
		request(token, "POST", testBase+"/agents/beta/playlist/reload", "", 404, nil)
		var ack struct {
			ID string `json:"event_id"`
		}
		request(token, "POST", testBase+"/agents/broadcast/playlist/reload", "", 202, &ack)
		var event eventStateResponse
		request(token, "GET", testBase+"/events/"+ack.ID, "", 200, &event)
		if len(event.Targets) != 1 || event.Targets[0] != "alpha" {
			t.Fatal(event)
		}
		request(token, "GET", otherBase+"/events/"+ack.ID, "", 404, nil)
	}
	request(admin, "DELETE", grant, "", 204, nil)
	request(operator, "GET", testBase+"/agents", "", 404, nil)
	request(operator, "GET", otherBase+"/agents", "", 200, nil)
	if err := s.store.RemoveAgent(ctx, other.ID, "beta"); err != nil {
		t.Fatal(err)
	}
	request(admin, "DELETE", otherBase, "", 204, nil)
	request(operator, "GET", otherBase, "", 404, nil)
}

func TestDisplayPairing(t *testing.T) {
	s := testServerWithAgents(t, Config{})
	edge := testDeviceListener(t, s)
	admin, request := tenantAPI(t, s)
	_, operator, err := testOperator(t, s, "viewer", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	const preview = testBase + "/pairings/preview"
	const approve = testBase + "/pairings/approve"
	cfg, client := unpairedFixture(t, edge, "display")
	url := cfg.Transport.URL
	first := requestTestPairing(t, client, url)
	if len(first.Code) != 8 || first.AgentID != "" || requestTestPairing(t, client, url) != first {
		t.Fatal("unstable pairing")
	}
	code := strings.ToLower(first.Code[:4] + "-" + first.Code[4:])
	body := `{"code":"` + code + `"}`
	request(operator, "POST", preview, body, 403, nil)
	request(operator, "POST", approve, body, 403, nil)
	request(admin, "POST", preview, `{"code":"00000000"}`, 400, nil)
	var review store.Pairing
	request(admin, "POST", preview, body, 200, &review)
	if review.Hostname != "test-display" || review.Version != "integration" || review.ExpiresAt != first.ExpiresAt {
		t.Fatal(review)
	}
	approval := `{"code":"` + code + `","request_id":"` + review.RequestID + `","friendly_name":"Lobby"}`
	request(admin, "POST", approve, strings.Replace(approval, review.RequestID, strings.Repeat("a", 32), 1), 404, nil)
	request(admin, "POST", approve, approval[:len(approval)-1]+`,"agent_id":"chosen"}`, 400, nil)
	var result protocol.PairingReply
	request(admin, "POST", approve, approval, 200, &result)
	if !validHexBytes(result.AgentID, 16) || result.FriendlyName != "Lobby" || requestTestPairing(t, client, url) != result {
		t.Fatal("identity recovery failed")
	}
	closed := newServer(s.config, "closed")
	closed.config.Server.DisablePairing = true
	closed.store = s.store
	closed.pairingRequests.total = 6000
	closed.pairingRequests.until = time.Now().Add(time.Minute)
	closedEdge := testDeviceListener(t, closed)
	// Trust the second listener's certificate using the same device key.
	cfg.Agent.PinnedCertificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: closedEdge.Certificate().Raw}))
	recovery, err := device.Client(cfg.Agent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(recovery.CloseIdleConnections)
	if requestTestPairing(t, recovery, "wss"+strings.TrimPrefix(closedEdge.URL, "https")) != result {
		t.Fatal("disabling pairing prevented recovery of an approved ID")
	}
	request(admin, "POST", approve, approval, 404, nil)
	request(admin, "POST", preview, body, 404, nil)
	request(admin, "GET", testBase+"/agents/"+result.AgentID, "", 200, nil)
	_, replacement := unpairedFixture(t, edge, "display")
	next := requestTestPairing(t, replacement, url)
	request(admin, "POST", preview, `{"code":"`+next.Code+`"}`, 200, &review)
	var other store.Tenant
	request(admin, "POST", "/api/v1/tenants", `{"name":"Other"}`, 201, &other)
	rotate := `{"code":"` + next.Code + `","request_id":"` + review.RequestID + `","replace_agent_id":"` + result.AgentID + `","friendly_name":"Lobby"}`
	request(admin, "POST", "/api/v1/tenants/"+other.ID+"/pairings/approve", rotate, 404, nil)
	request(admin, "POST", approve, rotate, 200, nil)
	if requestTestPairing(t, replacement, url) != result || requestTestPairing(t, client, url).AgentID != "" {
		t.Fatal("replacement binding failed")
	}
}

func TestPairingDisabled(t *testing.T) {
	var cfg Config
	cfg.Server.DisablePairing = true
	s := testServerWithAgents(t, cfg)
	edge := testDeviceListener(t, s)
	admin, request := tenantAPI(t, s)
	device, client := unpairedFixture(t, edge, "display")
	if !requestTestPairing(t, client, device.Transport.URL).Disabled {
		t.Fatal("issued a code while disabled")
	}
	request(admin, "POST", testBase+"/pairings/preview", `{}`, 403, nil)
	request(admin, "POST", testBase+"/pairings/approve", `{}`, 403, nil)
}

func TestPairingRateLimits(t *testing.T) {
	var limiter pairingLimiter
	now := time.Now()
	if !limiter.allow("127.0.0.1:1", now, 1, 2) || limiter.allow("127.0.0.1:2", now, 1, 2) {
		t.Fatal("changing ports bypassed the source limit")
	}
	if !limiter.allow("127.0.0.2:1", now, 1, 2) || limiter.allow("127.0.0.3:1", now, 1, 2) {
		t.Fatal("incorrect global limit")
	}
	if !limiter.allow("127.0.0.1:2", now.Add(time.Minute), 1, 2) {
		t.Fatal("limit did not reset")
	}
}
