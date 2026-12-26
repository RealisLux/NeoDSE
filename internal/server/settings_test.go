// File purpose: Verifies tenant settings, override inheritance, sound ownership and safe removal.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/RealisLux/NeoDSE/internal/store"
)

func TestManagedDisplaySettings(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "one", "two")
	admin, request := tenantAPI(t, s)
	_, operator, err := testOperator(t, s, "operator", RoleContentManager)
	if err != nil {
		t.Fatal(err)
	}
	const defaults = testBase + "/display-settings"
	const display = testBase + "/agents/one/settings"
	const sounds = testBase + "/sounds"
	var other store.Tenant
	request(admin, "POST", "/api/v1/tenants", `{"name":"Other"}`, 201, &other)
	otherBase := "/api/v1/tenants/" + other.ID
	var owner struct {
		ID string `json:"service_account_id"`
	}
	request(admin, "GET", "/api/v1/session", "", 200, &owner)
	request(admin, "PUT", otherBase+"/members/"+owner.ID, `{"roles":["tenant_admin"]}`, 204, nil)
	for _, path := range []string{defaults, display, sounds} {
		request(operator, "GET", path, "", 403, nil)
	}
	request(operator, "PUT", display, `{}`, 403, nil)
	request(operator, "POST", sounds, `{}`, 403, nil)
	request(admin, "GET", otherBase+"/agents/one/settings", "", 404, nil)
	var d, a, b store.DisplaySettings
	request(admin, "GET", defaults, "", 200, &d)
	request(admin, "GET", display, "", 200, &a)
	update := func(cfg store.DisplaySettings, patch string) string {
		return `{"version":"` + cfg.Version + `","overrides":` + patch + `}`
	}
	request(admin, "PUT", defaults, update(d, `{"border_width":12,"clock":true}`), 200, &d)
	request(admin, "PUT", display, update(a, `{}`), 409, nil)
	request(admin, "GET", display, "", 200, &a)
	for _, invalid := range []string{`{"weston_scale":0}`, `{"weston_scale":0.9}`, `{"weston_scale":1.35}`, `{"weston_scale":3.1}`, `{"weston_scale":-1}`, `{"weston_transform":"flipped"}`, `{"clock":null}`, `{"clock":"false"}`, `{"border_width":65}`, `{"zoom":0.4}`, `{"serial_port":"/dev/ttyUSB0"}`, `{"cec_adapter":"../cec0"}`, `{"command":"x"}`, `{"sound_info":"https://example.com"}`} {
		request(admin, "PUT", display, update(a, invalid), 400, nil)
	}
	request(admin, "PUT", display, update(a, `{"clock":false,"disconnect_grace_seconds":0,"weston_scale":1.3,"fullscreen_clock_duration":10}`), 200, &a)
	request(admin, "PUT", defaults, update(d, `{"border_width":15,"weston_scale":2,"weston_transform":"rotate-90","fullscreen_clock":true,"fullscreen_clock_duration":30}`), 200, &d)
	request(admin, "GET", display, "", 200, &a)
	request(admin, "GET", testBase+"/agents/two/settings", "", 200, &b)
	if !a.Values.FullscreenClock || !b.Values.FullscreenClock || a.Values.FullscreenClockDuration != 10 || b.Values.FullscreenClockDuration != 30 {
		t.Fatal("bad full-screen clock inheritance")
	}
	if a.Values.WestonScale != 1.3 || b.Values.WestonScale != 2 || a.Values.WestonTransform != "rotate-90" || b.Values.WestonTransform != "rotate-90" {
		t.Fatal("bad display output inheritance")
	}
	if a.Values.Clock || a.Values.Grace != 0 || a.Values.Width != 15 || !b.Values.Clock || b.Values.Grace != 5 || b.Values.Width != 15 {
		t.Fatal("bad inheritance")
	}
	wav, err := os.ReadFile("../../assets/sounds/info.wav")
	if err != nil {
		t.Fatal(err)
	}
	var item store.Sound
	request(admin, "POST", sounds, `{"name":"invalid","wav":"AAAA"}`, 400, nil)
	upload := `{"name":"Bell","wav":"` + base64.StdEncoding.EncodeToString(wav) + `"}`
	request(admin, "POST", sounds, upload, 201, &item)
	request(admin, "POST", sounds, upload, 409, nil)
	path := sounds + "/" + item.ID
	request(admin, "GET", path, "", 200, nil)
	request(admin, "GET", otherBase+"/sounds/"+item.ID, "", 404, nil)
	request(admin, "DELETE", otherBase+"/sounds/"+item.ID, "", 404, nil)
	var otherCfg store.DisplaySettings
	request(admin, "GET", otherBase+"/display-settings", "", 200, &otherCfg)
	patch := `{"sound_info":"` + item.ID + `"}`
	request(admin, "PUT", otherBase+"/display-settings", update(otherCfg, patch), 400, nil)
	request(admin, "PUT", display, update(a, patch), 200, &a)
	if !a.Values.Clock || a.Values.Grace != 5 || !a.Snapshot.Valid() {
		t.Fatal("reset failed")
	}
	if _, err = s.store.Sound(t.Context(), testTenant, "two", item.ID); err == nil {
		t.Fatal("unassigned sound available")
	}
	request(admin, "DELETE", path, "", 409, nil)
	request(admin, "PUT", display, update(a, `{}`), 200, nil)
	request(admin, "DELETE", path, "", 204, nil)
}

func TestUploadTenSecondStereoWAV(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "one")
	admin, request := tenantAPI(t, s)
	const size = 44100 * 4 * 10
	wav := make([]byte, 44+size)
	copy(wav, "RIFF")
	copy(wav[8:], "WAVEfmt ")
	copy(wav[36:], "data")
	u := binary.LittleEndian
	u.PutUint32(wav[4:], size+36)
	u.PutUint32(wav[16:], 16)
	u.PutUint16(wav[20:], 1)
	u.PutUint16(wav[22:], 2)
	u.PutUint32(wav[24:], 44100)
	u.PutUint32(wav[28:], 44100*4)
	u.PutUint16(wav[32:], 4)
	u.PutUint16(wav[34:], 16)
	u.PutUint32(wav[40:], size)
	body := `{"name":"Stereo","wav":"` + base64.StdEncoding.EncodeToString(wav) + `"}`
	var item store.Sound
	request(admin, "POST", testBase+"/sounds", body, 201, &item)
	request(admin, "GET", testBase+"/sounds/"+item.ID, "", 200, nil)
}

func TestSoundAccessRequiresAssignedLiveDevice(t *testing.T) {
	s := testServerWithAgents(t, Config{})
	edge := testDeviceListener(t, s)
	_, client := enrollFixture(t, s, edge, "screen", false)
	wav, err := os.ReadFile("../../assets/sounds/info.wav")
	if err != nil {
		t.Fatal(err)
	}
	item, err := s.store.AddSound(t.Context(), testTenant, "bell", wav)
	if err != nil {
		t.Fatal(err)
	}
	check := func(session string, want int) {
		req, err := http.NewRequestWithContext(t.Context(), "GET", edge.URL+"/v2/sounds/screen/"+item.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-NeoDSE-Session", session)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("got %d want %d", res.StatusCode, want)
		}
	}
	check("", 403)
	// Install both parts of the authenticated session fixture. The controller
	// checks the live transport route as well as the durable credential.
	s.link.mu.Lock()
	s.link.peers["screen"] = &directPeer{id: "test-connection"}
	s.link.mu.Unlock()
	session := &agentSession{connectionID: "test-connection", id: strings.Repeat("a", 32), credential: enrolledKey(t, s, "screen"), tenantID: testTenant}
	s.mu.Lock()
	s.sessions["screen"] = session
	s.mu.Unlock()
	check("wrong", 403)
	check(session.id, 404)
	cfg, err := s.store.Settings(t.Context(), testTenant, "screen")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Overrides["sound_info"] = json.RawMessage(`"` + item.ID + `"`)
	if _, err = s.store.SaveSettings(t.Context(), testTenant, "screen", cfg.Version, cfg.Overrides, nil); err != nil {
		t.Fatal(err)
	}
	check(session.id, 200)
}
