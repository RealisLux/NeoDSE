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
	for _, role := range []Role{RoleContentManager, RoleScheduleManager} {
		_, token, err := testOperator(t, s, string(role), role)
		if err != nil {
			t.Fatal(err)
		}
		var partial store.ScopeState
		request(token, "GET", base+"/state"+rev, "", 200, &partial)
		if (partial.Content != nil) != (role == RoleContentManager) || (partial.Schedule != nil) != (role == RoleScheduleManager) ||
			(partial.ContentVersion != "") != (role == RoleContentManager) ||
			(partial.ScheduleVersion != "") != (role == RoleScheduleManager) {
			t.Fatalf("%s read unexpected state %+v", role, partial)
		}
	}
	request(admin, "GET", base+"/state"+rev, "", 200, &state)
	if state.Content == nil || state.Schedule == nil || state.MixedContent || state.MixedSchedule {
		t.Fatal(state)
	}
	request(admin, "DELETE", testBase+"/agents/broadcast/schedule", "", 204, nil)
	request(admin, "PUT", base+rev, `{"name":"Hall","members":[]}`, 200, nil)
	request(admin, "POST", base+"/border"+rev, `{"severity":"warning"}`, 409, nil)
}
