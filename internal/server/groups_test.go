// File purpose: Checks tenant group publication, permissions and offline delivery.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"fmt"
	"testing"

	"github.com/RealisLux/NeoDSE/internal/store"
)

func TestScopedAbsoluteVolumeRejected(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "alpha")
	admin, request := tenantAPI(t, s)
	var group store.Group
	request(admin, "POST", testBase+"/groups", `{"name":"Hall","members":["alpha"]}`, 201, &group)
	path := fmt.Sprintf("%s/groups/%s/display/volume?revision=%d", testBase, group.ID, group.Revision)
	request(admin, "POST", path, `{"level":42}`, 400, nil)
	request(admin, "POST", testBase+"/agents/broadcast/display/volume", `{"level":42}`, 400, nil)
}

func TestGroupPublication(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "alpha", "beta")
	admin, request := tenantAPI(t, s)
	_, viewer, err := testOperator(t, s, "viewer", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	delete(s.sessions, "beta")
	path := testBase + "/groups"
	var g store.Group
	request(viewer, "POST", path, `{"name":"Hall","members":[]}`, 403, nil)
	request(admin, "POST", path, `{"name":"Hall","members":["beta"]}`, 201, &g)
	base := path + "/" + g.ID
	rev := fmt.Sprintf("?revision=%d", g.Revision)
	request(viewer, "PUT", base+"/playlist"+rev, `{}`, 403, nil)
	request(admin, "GET", base+"/state", "", 400, nil)
	request(admin, "GET", base+"/state"+rev+"&revision=2", "", 400, nil)
	request(admin, "GET", base+"/state?revision=99999999999999999999", "", 400, nil)
	request(admin, "PUT", base+"/playlist"+rev, `{"urls":["https://example.org"]}`, 202, nil)
	request(admin, "POST", base+"/border"+rev, `{"severity":"warning"}`, 202, nil)
	request(admin, "PUT", base+"/schedule"+rev, `{"days":["tuesday"],"power_on":"09:00","power_off":"18:00","enabled":true,"reminder_enabled":false}`, 200, nil)
	var state store.ScopeState
	request(viewer, "GET", base+"/state"+rev, "", 403, nil)
	for _, role := range []Role{RoleContentManager, RoleScheduleManager, RoleTenantAdmin} {
		_, token, err := testOperator(t, s, string(role), role)
		if err != nil {
			t.Fatal(err)
		}
		var partial store.ScopeState
		request(token, "GET", base+"/state"+rev, "", 200, &partial)
		if (partial.Content != nil) != (role == RoleContentManager) || (partial.Schedule != nil) != (role == RoleScheduleManager) ||
			(partial.PlaylistCompliance != nil) != (role != RoleScheduleManager) ||
			(partial.ContentVersion != "") != (role == RoleContentManager) ||
			(partial.ScheduleVersion != "") != (role == RoleScheduleManager) {
			t.Fatalf("%s read unexpected state %+v", role, partial)
		}
		if role == RoleTenantAdmin {
			request(token, "PUT", base+"/playlist"+rev, `{"urls":["https://example.org"]}`, 403, nil)
			request(token, "GET", testBase+"/agents/broadcast/state", "", 403, nil)
		}
	}
	request(admin, "GET", base+"/state"+rev, "", 200, &state)
	if state.Content == nil || state.Schedule == nil || state.MixedContent || state.MixedSchedule || state.PlaylistCompliance["beta"] != "compliant" {
		t.Fatal(state)
	}
	// The offline member's saved configuration is authoritative.
	request(admin, "DELETE", testBase+"/agents/beta/playlist", "", 202, nil)
	request(admin, "GET", base+"/state"+rev, "", 200, &state)
	if !state.MixedContent || state.PlaylistCompliance["beta"] != "modified" {
		t.Fatal(state)
	}
	var broadcast store.ScopeState
	request(admin, "GET", testBase+"/agents/broadcast/state", "", 200, &broadcast)
	if broadcast.PlaylistCompliance != nil {
		t.Fatal("unexpected broadcast compliance")
	}
	request(admin, "DELETE", testBase+"/agents/broadcast/schedule", "", 204, nil)
	request(admin, "PUT", base+rev, `{"name":"Hall","members":[]}`, 200, nil)
	request(admin, "POST", base+"/border"+rev, `{"severity":"warning"}`, 409, nil)
}

func TestPlaylistClockContract(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "alpha")
	delete(s.sessions, "alpha")
	admin, request := tenantAPI(t, s)
	path := testBase + "/agents/alpha/playlist"
	for _, tc := range []struct {
		interval, duration int
		extra              string
		want               int
	}{
		{5, 60, "", 202}, {10, 1, "", 202}, {120, 15, "", 400}, {60, 61, "", 400},
		{60, 15, `,"show_seconds":false`, 400}, {60, 15, `,"show_date":true`, 400},
	} {
		body := fmt.Sprintf(`{"urls":["https://example.org"],"overlays":{"clock":{"interval_minutes":%d,"duration_seconds":%d%s}}}`, tc.interval, tc.duration, tc.extra)
		request(admin, "PUT", path, body, tc.want, nil)
	}
}
