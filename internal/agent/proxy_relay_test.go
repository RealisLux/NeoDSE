// File purpose: Verifies bounded bidirectional behavior of the agent loopback proxy relay.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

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
	agent := &Agent{client: upstream.Client(), sessionID: "session"}
	agent.config.Agent.ID = "display"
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
	if strings.Count(output.String(), "Proxy relay connection failed") != 1 || agent.proxyRelaySuppressed != 1 {
		t.Fatalf("first interval output=%q suppressed=%d", output.String(), agent.proxyRelaySuppressed)
	}

	agent.proxyRelayLastLog = time.Now().Add(-proxyRelayFailureLogInterval)
	agent.logProxyRelayFailure("upstream_dial", errors.New("connection refused"))
	if !strings.Contains(output.String(), "suppressed=1") || agent.proxyRelaySuppressed != 0 {
		t.Fatalf("second interval output=%q suppressed=%d", output.String(), agent.proxyRelaySuppressed)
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

// TestProxyRelayAvailabilityCoalescesTransitions verifies only the latest state is queued.
func TestProxyRelayAvailabilityCoalescesTransitions(t *testing.T) {
	agent := &Agent{proxyRelayStatus: make(chan bool, 1)}
	agent.setProxyRelayAvailability(false)
	agent.setProxyRelayAvailability(false)
	agent.setProxyRelayAvailability(true)

	select {
	case failed := <-agent.proxyRelayStatus:
		if failed {
			t.Fatal("stale proxy failure was not replaced by recovery")
		}
	default:
		t.Fatal("proxy recovery transition was not queued")
	}
	if agent.proxyRelayFailed {
		t.Fatal("proxy relay remained failed after recovery")
	}
}

// TestProxyRelayUIStatus verifies failure and recovery renderer messages.
func TestProxyRelayUIStatus(t *testing.T) {
	stage, severity, message := proxyRelayUIStatus(true)
	if stage != "proxy_connection_lost" || severity != "critical" {
		t.Fatalf("failure status = %q %q", stage, severity)
	}
	if message != "Connection to the proxy lost — reconnecting automatically" {
		t.Fatalf("failure message = %q", message)
	}
	stage, severity, message = proxyRelayUIStatus(false)
	if stage != "proxy_connection_restored" || severity != "success" {
		t.Fatalf("recovery status = %q %q", stage, severity)
	}
	if message != "Connection to the proxy restored" {
		t.Fatalf("recovery message = %q", message)
	}
}
