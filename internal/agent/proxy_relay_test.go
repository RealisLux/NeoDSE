// File purpose: Verifies bounded bidirectional behavior of the agent loopback proxy relay.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/coder/websocket"
)

// TestProxyRelayForwardsOnlyToConfiguredProxy verifies proxy relay forwards only to configured proxy.
func TestProxyRelayForwardsOnlyToConfiguredProxy(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/content/display" || r.Header.Get("X-NeoDSE-Session") != "session" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		kind, data, err := ws.Read(r.Context())
		if err == nil {
			_ = ws.Write(r.Context(), kind, data)
		}
	}))
	defer upstream.Close()
	ctx := t.Context()
	agent := &Agent{client: upstream.Client(), session: transportSession{id: "session", ctx: ctx}}
	agent.config.Agent.ID = "display"
	// A preconfigured local list alone must never change the WSS route.
	agent.config.LocalEgress.AuthorizedNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	agent.config.Transport.URL = "wss" + strings.TrimPrefix(upstream.URL, "https")
	if err := agent.startProxyRelay(ctx); err != nil {
		t.Fatal(err)
	}
	relayURL, err := url.Parse(agent.proxyRelayURL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialTimeout("tcp", relayURL.Host, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 4)
	if _, err := io.ReadFull(client, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "ping" {
		t.Fatalf("relay response = %q", response)
	}

}

// TestProxyRelayFailureLoggingIsRateLimited verifies proxy relay failure logging is rate limited.
func TestProxyRelayFailureLoggingIsRateLimited(t *testing.T) {
	var output bytes.Buffer
	originalOutput := log.Writer()
	originalFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(originalOutput)
		log.SetFlags(originalFlags)
	})

	agent := &Agent{}
	agent.logProxyRelayFailure("upstream_dial", errors.New("connection refused"))
	agent.logProxyRelayFailure("upstream_dial", errors.New("connection refused"))
	if strings.Count(output.String(), "Proxy relay connection failed") != 1 || !strings.Contains(output.String(), "suppressed=0") {
		t.Fatalf("unexpected warning output %q", output.String())
	}
	if n, ok := agent.proxyRelayWarnings.Allow(time.Now().Add(time.Minute)); !ok || n != 1 {
		t.Fatalf("suppressed relay warnings = %d, want 1", n)
	}
}

// TestExpectedProxyRelayClosureClassification verifies expected proxy relay closure classification.
func TestExpectedProxyRelayClosureClassification(t *testing.T) {
	if !expectedProxyRelayClosure(io.EOF) || !expectedProxyRelayClosure(net.ErrClosed) || !expectedProxyRelayClosure(os.ErrDeadlineExceeded) {
		t.Fatal("clean relay closure was classified as a failure")
	}
	if expectedProxyRelayClosure(errors.New("connection reset")) {
		t.Fatal("unexpected relay failure was classified as a clean closure")
	}
}

// TestConnectionSnapshot reconciles both process restarts and a lost acknowledgement.
func TestConnectionSnapshot(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "ui.sock")
	listen := func() net.Listener {
		ln, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	ln := listen()
	agent := &Agent{}
	agent.config.Agent.UISocket = socket
	agent.transportConnected.Store(true)
	update := func(failed, ack bool) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			agent.updateControlConnectionStatus()
		}()
		_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(time.Second))
		peer, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = peer.SetDeadline(time.Now().Add(time.Second))
		var got uiStatusRequest
		if err := json.NewDecoder(peer).Decode(&got); err != nil || got.ProxyFailed != failed || got.Stage != "waiting_for_playlist" {
			t.Fatalf("connection snapshot=%+v error=%v", got, err)
		}
		if ack {
			if err := json.NewEncoder(peer).Encode(uiResponse{Status: "accepted"}); err != nil {
				t.Fatal(err)
			}
		}
		_ = peer.Close()
		<-done
	}
	agent.setProxyRelayAvailability(false)
	update(true, true)
	// A new agent must explicitly clear the surviving renderer's failure.
	agent = &Agent{config: agent.config}
	agent.transportConnected.Store(true)
	update(false, true)
	agent.setProxyRelayAvailability(false)
	update(true, true)
	agent.setProxyRelayAvailability(true)
	update(false, false)
	update(false, true)
	agent.updateControlConnectionStatus() // No new request after acknowledgement.
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ln = listen()
	update(false, true)
}

// TestLocalEgressSession requires a local opt-in and a live session for the
// exact display, including when the UI outlives an agent reconnection.
func TestLocalEgressSession(t *testing.T) {
	var update protocol.Settings
	if protocol.Decode([]byte(`{"snapshot":{"values":{"local_egress":{"enabled":true}}}}`), &update) == nil {
		t.Fatal("managed settings accepted local routing policy")
	}
	a, _ := newSessionAgent(t)
	id := a.config.Agent.ID
	token := hex.EncodeToString(a.session.keys[keyderivation.ProxyClient])
	if a.localEgressSession(id, token) != nil {
		t.Fatal("local egress active by default")
	}
	previous := a.session.ctx
	a.clearSession()
	if previous.Err() == nil {
		t.Fatal("clearing the session did not cancel its requests")
	}
	ctx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	a.config.LocalEgress.Enabled = true
	if err := a.installSession(ctx, testChannelKey(), "session-2", strings.Repeat("33", 32), strings.Repeat("44", 32)); err != nil {
		t.Fatal(err)
	}
	fresh := hex.EncodeToString(a.session.keys[keyderivation.ProxyClient])
	if a.localEgressSession(id, token) != nil || a.localEgressSession("other", fresh) != nil {
		t.Fatal("accepted stale or foreign credentials")
	}
	session := a.localEgressSession(id, fresh)
	if session == nil || session.Err() != nil {
		t.Fatal("rejected current session")
	}
	disconnect()
	if session.Err() == nil || a.ctx.Err() != nil {
		t.Fatal("lost transport must cancel egress while the agent keeps running")
	}
	a.clearSession()
	if a.localEgressSession(id, fresh) != nil {
		t.Fatal("local egress survived disconnect")
	}
}
