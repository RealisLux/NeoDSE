// File purpose: Exercises the real agent, controller, transport, and Unix IPC boundary together.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/agent"
	"github.com/RealisLux/NeoDSE/internal/cli"
	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/coder/websocket"
	"go.yaml.in/yaml/v3"
)

// agentUIFixture implements only the renderer's IPC boundary; GTK and browser
// confinement remain covered by the native and installed-host harnesses.
type agentUIFixture struct {
	path             string
	mu               sync.Mutex
	mode             string
	urls             []string
	durations        []int
	clock            *instruction.ClockOverlay
	pairingCode      string
	borderWidth      int
	proxyToken       string
	proxyURL         string
	proxyFailed      bool
	credentials      int
	updates          int
	failPlaylist     atomic.Bool
	restartRequested atomic.Bool
	stop             func()
}

// newAgentUIFixture starts an isolated renderer fixture on a temporary socket.
func newAgentUIFixture(t *testing.T) *agentUIFixture {
	t.Helper()
	return newAgentUIFixtureAt(t, filepath.Join(t.TempDir(), "ui.sock"))
}

// newAgentUIFixtureAt can replace a renderer at its configured Unix socket path.
func newAgentUIFixtureAt(t *testing.T, path string) *agentUIFixture {
	t.Helper()
	ui := &agentUIFixture{path: path, mode: "waiting"}
	listener, err := net.Listen("unix", ui.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ui.path, 0o660); err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				data, err := io.ReadAll(io.LimitReader(conn, (1<<20)+1))
				if err == nil && len(data) == 0 {
					return // The agent canceled before sending a request.
				}
				if err != nil || len(data) > 1<<20 || !bytes.HasSuffix(data, []byte("\n")) {
					t.Error("agent sent invalid IPC framing")
					return
				}
				var request struct {
					Command     string                       `json:"cmd"`
					URL         string                       `json:"url"`
					Token       string                       `json:"token"`
					URLs        []string                     `json:"urls"`
					Durations   []int                        `json:"durations"`
					Overlays    instruction.PlaylistOverlays `json:"overlays"`
					Code        string                       `json:"code"`
					Width       int                          `json:"border_width"`
					ProxyFailed *bool                        `json:"proxy_failed"`
				}
				if err := json.Unmarshal(data, &request); err != nil {
					t.Error("agent sent invalid IPC JSON")
					return
				}
				response := map[string]string{"status": "accepted"}
				switch request.Command {
				case "settings":
					ui.mu.Lock()
					ui.borderWidth = request.Width
					ui.mu.Unlock()
				case "pairing":
					ui.mu.Lock()
					ui.pairingCode = request.Code
					ui.mu.Unlock()
				case "proxy_config":
					ui.mu.Lock()
					ui.proxyURL = request.URL
					ui.mu.Unlock()
				case "proxy_auth":
					ui.mu.Lock()
					ui.proxyToken = request.Token
					ui.credentials++
					ui.mu.Unlock()
				case "status":
					if request.ProxyFailed == nil {
						t.Error("missing proxy state")
					} else {
						ui.mu.Lock()
						ui.proxyFailed = *request.ProxyFailed
						ui.mu.Unlock()
					}
				case "playback":
					ui.mu.Lock()
					ui.clock = request.Overlays.Clock
					ui.mu.Unlock()
				case "playlist", "default":
					if request.Command == "playlist" && ui.failPlaylist.Swap(false) {
						response = map[string]string{"status": "failed", "error": "simulated renderer failure"}
						break
					}
					ui.mu.Lock()
					ui.mode, ui.urls, ui.durations = request.Command, request.URLs, request.Durations
					ui.clock = request.Overlays.Clock
					ui.updates++
					ui.mu.Unlock()
				case "reload":
					ui.mu.Lock()
					ui.updates++
					ui.mu.Unlock()
				case "banner", "border":
					ui.mu.Lock()
					if ui.mode != "playlist" {
						response["status"] = "hidden"
					}
					ui.mu.Unlock()
				}
				// Agent shutdown can close the socket while a reply is pending.
				if err := json.NewEncoder(conn).Encode(response); err != nil &&
					!errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET) {
					t.Errorf("reply to renderer command %q: %v", request.Command, err)
				}
				if request.Command == "restart" {
					ui.restartRequested.Store(true)
				}
			}()
		}
	})
	var stopOnce sync.Once
	ui.stop = func() { stopOnce.Do(func() { _ = listener.Close(); workers.Wait() }) }
	t.Cleanup(ui.stop)
	return ui
}

// displaying reports whether the fixture currently renders exactly one URL.
func (ui *agentUIFixture) displaying(url string) bool {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	return ui.mode == "playlist" && len(ui.urls) == 1 && ui.urls[0] == url
}

func TestAgentUIFixtureHandlesAbandonedReply(t *testing.T) {
	ui := newAgentUIFixture(t)
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: ui.path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.CloseRead(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "{\"cmd\":\"reload\"}\n"); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	fleetWait(t, nil, 5*time.Second, func() bool {
		ui.mu.Lock()
		defer ui.mu.Unlock()
		return ui.updates == 1
	})
	ui.stop()
}

// TestRealAgentIntegration covers authenticated application, receipt semantics,
// failed application, reconnect, restart, and joined shutdown.
func TestRealAgentIntegration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var settings Config
	settings.Server.ContentLimits = config.ConnectionLimits{MaxConnections: 1, MaxAgentConnections: 1}
	controller := testServerWithAgents(t, settings)
	streamEnded := make(chan struct{})
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() == "http://content.example/hold" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			close(streamEnded)
			return
		}
		if r.URL.String() != "http://content.example/page" || r.Header.Get("Proxy-Authorization") == "" {
			http.Error(w, "invalid proxy request", http.StatusForbidden)
			return
		}
		io.WriteString(w, "proxied page")
	})
	content := httptest.NewServer(proxyHandler)
	t.Cleanup(content.Close)
	proxyAddress := content.Listener.Addr().String()
	controller.config.Server.ContentProxy = proxyAddress
	edge := testDeviceListener(t, controller)
	controller.startBackgroundServices(ctx)
	t.Cleanup(func() { cancel(); controller.workers.Wait() })
	handler, token := testAPI(t, controller)
	api := httptest.NewTLSServer(handler)
	t.Cleanup(api.Close)
	client := api.Client()
	client.Timeout = 10 * time.Second
	t.Cleanup(client.CloseIdleConnections)
	ui := newAgentUIFixture(t)
	cfg, enrolledClient := unpairedFixture(t, edge, "display")
	cfg.Agent.UISocket = ui.path
	agentConfig, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	agentPath := filepath.Join(t.TempDir(), "agent.yaml")
	if err = os.WriteFile(agentPath, agentConfig, 0600); err != nil {
		t.Fatal(err)
	}
	startAgent := func() func() {
		agentContext, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- agent.Run(agentContext, []string{"--config", agentPath}, "integration-agent") }()
		var once sync.Once
		join := func() {
			once.Do(func() {
				stop()
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(10 * time.Second):
					stacks := make([]byte, 1<<20)
					t.Errorf("agent did not join shutdown\n%s", stacks[:runtime.Stack(stacks, true)])
				}
			})
		}
		t.Cleanup(join)
		return join
	}
	stopAgent := startAgent()
	failures := make(chan error)
	var code string
	fleetWait(t, failures, 15*time.Second, func() bool {
		ui.mu.Lock()
		defer ui.mu.Unlock()
		code = ui.pairingCode
		return len(code) == 8 && ui.proxyToken == "" && ui.proxyURL == ""
	})
	// Renderer recovery is local even when the next enrollment poll is far away.
	ui.stop()
	ui = newAgentUIFixtureAt(t, cfg.Agent.UISocket)
	fleetWait(t, failures, 4*time.Second, func() bool {
		ui.mu.Lock()
		defer ui.mu.Unlock()
		return ui.pairingCode == code && ui.proxyToken == "" && ui.proxyURL == ""
	})
	var pending store.Pairing
	payload := fleetResponse(t, client, api.URL, token, "POST", testBase+"/pairings/preview", `{"code":"`+code+`"}`, http.StatusOK)
	if err := json.Unmarshal(payload, &pending); err != nil || pending.Version != "integration-agent" || pending.Hostname == "" {
		t.Fatal("invalid pairing review")
	}
	var result protocol.PairingReply
	payload = fleetResponse(t, client, api.URL, token, "POST", testBase+"/pairings/approve", `{"code":"`+code+`","request_id":"`+pending.RequestID+`","friendly_name":"Lobby"}`, http.StatusOK)
	if err := json.Unmarshal(payload, &result); err != nil || !validHexBytes(result.AgentID, 16) {
		t.Fatal("invalid display ID")
	}
	cfg.Agent.ID = result.AgentID
	fleetWait(t, failures, 15*time.Second, func() bool { return controller.sessionFor(cfg.Agent.ID) != nil })
	fleetWait(t, failures, 15*time.Second, func() bool {
		statuses, err := controller.store.AgentStatuses(ctx, testTenant)
		return err == nil && len(statuses) == 1 && statuses[0].FriendlyName == "Lobby" && statuses[0].Version == "integration-agent" && !statuses[0].LastSeen.IsZero()
	})
	// Apply a live tenant edit, transfer a real audio clip over the device
	// listener and observe a signed application report on the same session.
	sessionBefore := controller.sessionFor(cfg.Agent.ID)
	ui.mu.Lock()
	initialWidth := ui.borderWidth
	ui.mu.Unlock()
	if initialWidth != 6 {
		t.Fatal("missing initial GTK settings", initialWidth)
	}
	wav, err := os.ReadFile("../../assets/sounds/info.wav")
	if err != nil {
		t.Fatal(err)
	}
	sound, err := controller.store.AddSound(ctx, testTenant, "Chime", wav)
	if err != nil {
		t.Fatal(err)
	}
	var defaults store.DisplaySettings
	payload = fleetResponse(t, client, api.URL, token, "GET", testBase+"/display-settings", "", 200)
	if err = json.Unmarshal(payload, &defaults); err != nil {
		t.Fatal(err)
	}
	payload = fleetResponse(t, client, api.URL, token, "PUT", testBase+"/display-settings",
		`{"version":"`+defaults.Version+`","overrides":{"border_width":13,"sound_info":"`+sound.ID+`"}}`, 200)
	if err = json.Unmarshal(payload, &defaults); err != nil {
		t.Fatal(err)
	}
	latest, err := controller.store.Settings(ctx, testTenant, cfg.Agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	fleetWait(t, failures, 20*time.Second, func() bool {
		ui.mu.Lock()
		defer ui.mu.Unlock()
		report := sessionBefore.report.Load()
		return ui.borderWidth == 13 && report != nil && report.Applied == latest.Revision && report.Issue == ""
	})
	if controller.sessionFor(cfg.Agent.ID) != sessionBefore {
		t.Fatal("settings failed or interrupted transport", err)
	}
	assertProxySession := func() {
		t.Helper()
		fleetWait(t, failures, 15*time.Second, func() bool {
			session := controller.sessionFor(cfg.Agent.ID)
			ui.mu.Lock()
			token := ui.proxyToken
			ui.mu.Unlock()
			return session != nil && token != "" && token == hex.EncodeToString(session.keys[keyderivation.ProxyClient])
		})
	}
	assertProxySession()
	ui.mu.Lock()
	relayURL, proxyToken := ui.proxyURL, ui.proxyToken
	ui.mu.Unlock()
	localProxy, err := url.Parse(relayURL)
	if err != nil || localProxy.Hostname() != "127.0.0.1" {
		t.Fatalf("renderer proxy URL %q: %v", relayURL, err)
	}
	localProxy.User = url.UserPassword(cfg.Agent.ID, proxyToken)
	browser := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(localProxy)}, Timeout: 10 * time.Second}
	defer browser.CloseIdleConnections()
	resp, err := browser.Get("http://content.example/page")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "proxied page" {
		t.Fatalf("content stream: HTTP %d, %q, %v", resp.StatusCode, body, err)
	}

	// The proxy can fail independently of the control session. Once the UI
	// receives the outage, recovery must work without another page request.
	content.Close()
	browser.CloseIdleConnections()
	if resp, err := browser.Get("http://content.example/page"); err == nil {
		resp.Body.Close()
		t.Fatal("content request succeeded without a proxy")
	}
	fleetWait(t, failures, 5*time.Second, func() bool {
		ui.mu.Lock()
		defer ui.mu.Unlock()
		return ui.proxyFailed
	})
	restored := httptest.NewUnstartedServer(proxyHandler)
	_ = restored.Listener.Close()
	restored.Listener, err = net.Listen("tcp4", proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	restored.Start()
	t.Cleanup(restored.Close)
	fleetWait(t, failures, 20*time.Second, func() bool {
		ui.mu.Lock()
		defer ui.mu.Unlock()
		return !ui.proxyFailed
	})

	for path, want := range map[string]int{"/v2/content/" + cfg.Agent.ID: 403, "/v2/control/another-display": 403, "/internal/v1/proxy/authorize": 404, testBase + "/agents": 404} {
		resp, err := enrolledClient.Get(edge.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("agent listener %s: got HTTP %d, want %d", path, resp.StatusCode, want)
		}
	}
	route := testBase + "/agents/" + cfg.Agent.ID
	for path, body := range map[string]string{
		"banner": `{"message":"integration","severity":"info","duration_seconds":1}`,
		"border": `{"severity":"warning","duration_seconds":1}`,
	} {
		id := fleetRequest(t, client, api.URL, token, "POST", route+"/"+path, body)
		fleetWaitEvent(t, controller, failures, id, 1, "accepted")
		state, err := controller.store.Event(ctx, testTenant, id)
		if err != nil || len(state.Deliveries) != 1 || state.Deliveries[0].Reason == "" ||
			len(state.Receipts) == 0 || state.Receipts[len(state.Receipts)-1].Value != "hidden" {
			t.Fatalf("hidden %s result: %+v error=%v", path, state, err)
		}
	}
	const pages = `{"urls":["https://display.example/b","https://display.example/a"],"interval":15,"durations":[42,0]`
	event := fleetRequest(t, client, api.URL, token, "PUT", route+"/playlist", pages+`,"overlays":{"clock":{"interval_minutes":60,"offset_minutes":5,"duration_seconds":15,"show_seconds":true,"show_date":false}}}`)
	fleetWaitEvent(t, controller, failures, event, 1, "accepted")
	ui.mu.Lock()
	matched := slices.Equal(ui.urls, []string{"https://display.example/b", "https://display.example/a"}) && slices.Equal(ui.durations, []int{42, 0})
	matched = matched && ui.clock != nil && *ui.clock == (instruction.ClockOverlay{IntervalMinutes: 60, OffsetMinutes: 5, DurationSeconds: 15, ShowSeconds: true})
	beforeClockEdit := ui.updates
	ui.mu.Unlock()
	if !matched {
		t.Fatal("playlist order, timing or clock lost before renderer IPC")
	}
	event = fleetRequest(t, client, api.URL, token, "PUT", route+"/playlist", pages+"}")
	fleetWaitEvent(t, controller, failures, event, 1, "accepted")
	ui.mu.Lock()
	removedInPlace := ui.clock == nil && ui.updates == beforeClockEdit
	ui.mu.Unlock()
	if !removedInPlace {
		t.Fatal("clock removal did not update playback in place")
	}
	const firstURL = "https://display.example/first"
	event = fleetRequest(t, client, api.URL, token, "PUT", route+"/playlist", `{"urls":["`+firstURL+`"]}`)
	fleetWaitEvent(t, controller, failures, event, 1, "accepted")
	if !ui.displaying(firstURL) {
		t.Fatal("accepted desired state did not reach renderer IPC")
	}
	event = fleetRequest(t, client, api.URL, token, "POST", route+"/banner", `{"message":"integration","severity":"info","duration_seconds":1}`)
	fleetWaitEvent(t, controller, failures, event, 1, "completed")
	ui.failPlaylist.Store(true)
	const latestURL = "https://display.example/latest"
	event = fleetRequest(t, client, api.URL, token, "PUT", route+"/playlist", `{"urls":["`+latestURL+`"]}`)
	fleetWaitEvent(t, controller, failures, event, 1, "failed")
	if !ui.displaying(firstURL) {
		t.Fatal("failed application changed visible content")
	}
	// Failed application must recover without an operator forcing a reconnect.
	fleetWait(t, failures, 15*time.Second, func() bool { return ui.displaying(latestURL) })
	// Each reconnect installs a fresh proxy credential. The page reload that
	// follows reconciliation is deliberately spread over several seconds.
	// A forced reset must not race the handshake of the session it replaces: a
	// session reset before reconciliation publishes is rejected without progress,
	// and the agent doubles its reconnect delay each time. Slow storage widens
	// that window, so wait until the controller has sent the reconciled state.
	reconciled := func() bool {
		session := controller.sessionFor(cfg.Agent.ID)
		if session == nil {
			return false
		}
		session.sendMu.Lock()
		defer session.sendMu.Unlock()
		return session.nextSend > 0
	}
	for range 6 {
		fleetWait(t, failures, 15*time.Second, reconciled)
		ui.mu.Lock()
		before := ui.credentials
		previousToken := ui.proxyToken
		ui.mu.Unlock()
		previous := controller.sessionFor(cfg.Agent.ID)
		controller.resetAgentConnection(cfg.Agent.ID, previous)
		fleetWait(t, failures, 15*time.Second, func() bool {
			ui.mu.Lock()
			updated := ui.credentials > before
			ui.mu.Unlock()
			current := controller.sessionFor(cfg.Agent.ID)
			return updated && current != nil && current != previous
		})
		assertProxySession()
		ui.mu.Lock()
		unchangedToken := ui.proxyToken == previousToken
		ui.mu.Unlock()
		if unchangedToken {
			t.Fatal("reconnect reused the previous proxy session credential")
		}
	}
	// A new renderer has no playlist even though the agent still remembers its revision.
	ui.stop()
	ui = newAgentUIFixtureAt(t, ui.path)
	// Renderer replacement is detected on the ten-second heartbeat. Allow three
	// complete periods because package-local runs every Go package concurrently.
	fleetWait(t, failures, 30*time.Second, func() bool { return ui.displaying(latestURL) })
	ui.mu.Lock()
	restoredWidth := ui.borderWidth
	ui.mu.Unlock()
	if restoredWidth != 13 {
		t.Fatal("replacement renderer lost appearance")
	}
	assertProxySession()
	stopAgent()
	ui.mu.Lock()
	ui.mode, ui.urls = "waiting", nil
	ui.mu.Unlock()
	startAgent()
	fleetWait(t, failures, 15*time.Second, func() bool { return ui.displaying(latestURL) })
	assertProxySession()
	// Keep a content connection open while its control identity is replaced.
	ui.mu.Lock()
	currentRelay, currentToken := ui.proxyURL, ui.proxyToken
	ui.mu.Unlock()
	relay, err := url.Parse(currentRelay)
	if err != nil {
		t.Fatal(err)
	}
	relay.User = url.UserPassword(cfg.Agent.ID, currentToken)
	streamingBrowser := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(relay)}, Timeout: 15 * time.Second}
	defer streamingBrowser.CloseIdleConnections()
	held, err := streamingBrowser.Get("http://content.example/hold")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Body.Close()
	session := controller.sessionFor(cfg.Agent.ID)
	if session == nil {
		t.Fatal("active content stream lost its control session")
	}
	extra, denied, err := websocket.Dial(ctx, cfg.Transport.URL+"/v2/content/"+cfg.Agent.ID, &websocket.DialOptions{
		HTTPClient: enrolledClient, HTTPHeader: http.Header{"X-NeoDSE-Session": {session.id}},
	})
	if extra != nil {
		extra.CloseNow()
	}
	if err == nil || denied == nil || denied.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second WSS stream exceeded configured capacity: response=%v, err=%v", denied, err)
	}
	enrollFixture(t, controller, edge, cfg.Agent.ID, true)
	select {
	case <-streamEnded:
	case <-time.After(5 * time.Second):
		t.Fatal("replacing the device key left an active proxy stream open")
	}
	revoked, err := enrolledClient.Get(edge.URL + "/v2/control/" + cfg.Agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	revoked.Body.Close()
	if revoked.StatusCode != http.StatusForbidden {
		t.Errorf("revoked key received HTTP %d", revoked.StatusCode)
	}
	if contents, err := os.ReadFile(agentPath); err != nil || !bytes.Equal(contents, agentConfig) {
		t.Fatal("routine agent operation modified enrollment configuration")
	}
}

func testDeviceListener(t *testing.T, s *Server) *httptest.Server {
	t.Helper()
	s.link = newDirectLink()
	h := httptest.NewUnstartedServer(s.agentHandler())
	h.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	h.StartTLS()
	t.Cleanup(h.Close)
	return h
}

func unpairedFixture(t *testing.T, h *httptest.Server, id string) (config.Agent, *http.Client) {
	t.Helper()
	key, err := device.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := device.NewCertificate(id, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "agent.crt"), filepath.Join(dir, "agent.key")
	if err = os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(certPath, cert, 0644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Agent{Agent: config.AgentSettings{ID: id, TLSCert: certPath, TLSKey: keyPath, PinnedCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}))}, Transport: config.Endpoint{URL: "wss" + strings.TrimPrefix(h.URL, "https")}, CEC: config.CECSettings{Device: "/dev/cec0"}}
	client, _, err := device.Client(cfg.Agent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return cfg, client
}

func enrollFixture(t *testing.T, s *Server, h *httptest.Server, id string, replace bool) (config.Agent, *http.Client) {
	t.Helper()
	cfg, client := unpairedFixture(t, h, id)
	code := requestTestPairing(t, client, cfg.Transport.URL).Code
	request, err := s.store.PreviewPairing(t.Context(), code, s.now())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.store.ApprovePairing(t.Context(), store.Approval{TenantID: testTenant, Code: code, RequestID: request.RequestID, AgentID: id, Replace: replace}, s.now()); err != nil {
		t.Fatal(err)
	}
	if replace {
		s.authenticatedSession(t.Context(), id)
	}
	return cfg, client
}

// TestAgentSystemActions runs the agent entry point outside systemd. No power
// hook is installed in this test, so the child can only return an exit status.
func TestAgentSystemActions(t *testing.T) {
	const childConfig = "NEODSE_TEST_ACTION_CONFIG"
	if path := os.Getenv(childConfig); path != "" {
		os.Args = []string{"neodse-agent", "--config", path}
		cli.Main("neodse-agent", agent.Run)
		return
	}
	for action, code := range map[string]int{"reboot": 80, "shutdown": 81} {
		t.Run(action, func(t *testing.T) {
			controller := testServerWithAgents(t, Config{})
			edge := testDeviceListener(t, controller)
			handler, token := testAPI(t, controller)
			api := httptest.NewTLSServer(handler)
			defer api.Close()
			ui := newAgentUIFixture(t)
			const id = "actions-display"
			cfg, _ := enrollFixture(t, controller, edge, id, false)
			cfg.Agent.UISocket = ui.path
			data, err := yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "agent.yaml")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAgentSystemActions$")
			child.Env = append(os.Environ(), childConfig+"="+path)
			var output bytes.Buffer
			child.Stderr = &output
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if child.ProcessState == nil {
					cancel()
					_ = child.Wait()
				}
				if t.Failed() {
					t.Log(output.String())
				}
			}()
			fleetWait(t, nil, 10*time.Second, func() bool { return controller.sessionFor(id) != nil })
			const route = testBase + "/agents/" + id + "/"
			if action == "reboot" {
				// Model systemd replacing the UI only after it acknowledged restart.
				session := controller.sessionFor(id)
				const page = "https://display.example/restart"
				event := fleetRequest(t, api.Client(), api.URL, token, "PUT", route+"playlist", `{"urls":["`+page+`"]}`)
				fleetWaitEvent(t, controller, nil, event, 1, "accepted")
				event = fleetRequest(t, api.Client(), api.URL, token, "POST", route+"restart", "")
				fleetWait(t, nil, 5*time.Second, ui.restartRequested.Load)
				ui.stop()
				replacement := newAgentUIFixtureAt(t, ui.path)
				fleetWaitEvent(t, controller, nil, event, 1, "completed")
				fleetWait(t, nil, 5*time.Second, func() bool { return replacement.displaying(page) })
				if session != controller.sessionFor(id) {
					t.Fatal("restart disconnected the agent")
				}
			}
			event := fleetRequest(t, api.Client(), api.URL, token, "POST", route+action, "")
			err = child.Wait()
			if child.ProcessState.ExitCode() != code {
				t.Fatalf("wanted status %d, got %v", code, err)
			}
			fleetWaitEvent(t, controller, nil, event, 1, "accepted")
		})
	}
}

func requestTestPairing(t *testing.T, client *http.Client, url string) protocol.PairingReply {
	t.Helper()
	ws, _, err := websocket.Dial(t.Context(), url+"/v2/enroll", &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	if err = ws.Write(t.Context(), websocket.MessageText, []byte(`{"hostname":"test-display","version":"integration"}`)); err != nil {
		t.Fatal(err)
	}
	_, raw, err := ws.Read(t.Context())
	var reply protocol.PairingReply
	if err != nil || protocol.Decode(raw, &reply) != nil {
		t.Fatal("pairing reply", err)
	}
	return reply
}

// TestLocalEgressPolicy exercises the actual agent and device listener without
// a controller content proxy. The authorized origin is deliberately outside
// the display's CIDR so no traffic can leave the test host.
func TestLocalEgressPolicy(t *testing.T) {
	const id = "local-display"
	const page = "http://192.0.2.1/page"
	controller := testServerWithAgents(t, Config{})
	edge := testDeviceListener(t, controller)
	cfg, deviceClient := enrollFixture(t, controller, edge, id, false)
	ui := newAgentUIFixture(t)
	cfg.Agent.UISocket = ui.path
	cfg.LocalEgress = config.LocalEgressSettings{Enabled: true, AuthorizedNetworks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, []string{"--config", path}, "test") }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var relay, token string
	fleetWait(t, nil, 10*time.Second, func() bool {
		ui.mu.Lock()
		defer ui.mu.Unlock()
		relay, token = ui.proxyURL, ui.proxyToken
		return relay != "" && token != ""
	})
	endpoint, err := url.Parse(relay)
	if err != nil || endpoint.Hostname() != "127.0.0.1" {
		t.Fatalf("invalid loopback endpoint: %v", err)
	}
	check := func(password string, want int) {
		t.Helper()
		endpoint.User = url.UserPassword(id, password)
		browser := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(endpoint)}, Timeout: 5 * time.Second}
		defer browser.CloseIdleConnections()
		resp, err := browser.Get(page)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("local egress returned %d, want %d", resp.StatusCode, want)
		}
	}
	check(strings.Repeat("0", 64), http.StatusProxyAuthRequired)
	check(token, http.StatusForbidden)
	content := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{page}}
	if _, err := controller.store.UpdateDesiredStates(ctx, testTenant, "local", "test", []string{id}, store.DesiredChange{Content: &content}, time.Now()); err != nil {
		t.Fatal(err)
	}
	check(token, http.StatusBadGateway) // Origin approved, address denied locally.
	if _, err := controller.store.RevokeProxyPolicy(ctx, testTenant, id); err != nil {
		t.Fatal(err)
	}
	check(token, http.StatusForbidden)

	// Neither a foreign TLS key nor a mismatched identity can use this route.
	_, other := unpairedFixture(t, edge, "other")
	for client, claim := range map[*http.Client]string{other: id, deviceClient: "other"} {
		body := `{"agent_id":"` + claim + `","token":"` + token + `","host":"192.0.2.1","port":"80","scheme":"http"}`
		resp, err := client.Post(edge.URL+"/v2/content/"+id+"/authorize", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("foreign identity returned HTTP %d", resp.StatusCode)
		}
	}
}
