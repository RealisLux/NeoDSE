// File purpose: Verifies tenant discovery, authorization and isolation across controller routes.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
)

func TestTenantBoundaries(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "alpha")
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
	var other store.Tenant
	request(admin, "POST", "/api/v1/tenants", `{"name":"Second"}`, 201, &other)
	otherBase := "/api/v1/tenants/" + other.ID
	request(admin, "PUT", otherBase, `{"name":"Renamed"}`, 200, &other)
	if other.Name != "Renamed" {
		t.Fatal(other)
	}
	request(admin, "POST", "/api/v1/tenants", `{"name":"Renamed"}`, 409, nil)
	ctx, now := t.Context(), time.Now()
	if err := s.store.Invite(ctx, other.ID, "beta", "invite", false, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.store.Redeem(ctx, "beta", "invite", strings.Repeat("a", 64), now); err != nil {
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
