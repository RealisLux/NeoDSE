// File purpose: Relays UI proxy connections through a volatile loopback endpoint to the configured peer.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/relay"
	"github.com/coder/websocket"
)

const (
	proxyRelayConnections        = 64
	proxyRelayDialTimeout        = 10 * time.Second
	proxyRelayFailureLogInterval = 30 * time.Second
)

// startProxyRelay creates the only TCP endpoint available to WebKit. The relay
// forwards bytes to the configured explicit proxy; authorization and destination
// policy remain enforced by the server-side proxy.
func (a *Agent) startProxyRelay(ctx context.Context) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("start local proxy relay: %w", err)
	}
	a.proxyRelayURL = "http://" + listener.Addr().String()
	a.proxyRelayStatus = make(chan bool, 1)
	a.workers.Go(func() {
		<-ctx.Done()
		_ = listener.Close()
	})
	a.workers.Go(func() { a.publishProxyRelayStatus(ctx) })
	a.workers.Go(func() { a.serveProxyRelay(ctx, listener, a.config.Transport.URL) })
	return nil
}

// serveProxyRelay accepts bounded loopback connections until cancellation.
func (a *Agent) serveProxyRelay(ctx context.Context, listener net.Listener, upstreamAddress string) {
	capacity := make(chan struct{}, proxyRelayConnections)
	for {
		client, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				a.infof("! Local proxy relay stopped: %v", err)
			}
			return
		}
		select {
		case capacity <- struct{}{}:
			a.workers.Go(func() {
				defer func() { <-capacity }()
				a.relayProxyConnection(ctx, client, upstreamAddress)
			})
		default:
			a.logProxyRelayFailure("capacity", errors.New("connection limit reached"))
			_ = client.Close()
		}
	}
}

// relayProxyConnection copies one bounded connection to the configured remote proxy.
func (a *Agent) relayProxyConnection(ctx context.Context, client net.Conn, upstreamAddress string) {
	defer client.Close()
	a.sessionMu.Lock()
	sessionID := a.sessionID
	a.sessionMu.Unlock()
	if sessionID == "" {
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, proxyRelayDialTimeout)
	opts := &websocket.DialOptions{HTTPClient: a.client, HTTPHeader: http.Header{"X-NeoDSE-Session": {sessionID}}}
	ws, _, err := websocket.Dial(dialCtx, strings.TrimRight(upstreamAddress, "/")+"/v2/content/"+a.config.Agent.ID, opts)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			a.logProxyRelayFailure("upstream_dial", err)
			a.setProxyRelayAvailability(false)
		}
		return
	}
	upstream := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	ws.SetReadLimit(64 << 10)
	defer ws.CloseNow()
	a.setProxyRelayAvailability(true)
	defer upstream.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = client.Close(); _ = upstream.Close() })
	defer stopClose()

	firstErr := relay.Copy(client, upstream, relay.IdleTimeout)[0].Err
	if ctx.Err() == nil && !expectedProxyRelayClosure(firstErr) {
		a.logProxyRelayFailure("transfer", firstErr)
		a.setProxyRelayAvailability(false)
	}
}

// setProxyRelayAvailability coalesces relay state transitions for the UI publisher.
func (a *Agent) setProxyRelayAvailability(available bool) {
	failed := !available
	a.proxyRelayStateMu.Lock()
	defer a.proxyRelayStateMu.Unlock()
	if a.proxyRelayFailed == failed {
		return
	}
	a.proxyRelayFailed = failed
	if a.proxyRelayStatus == nil {
		return
	}
	select {
	case <-a.proxyRelayStatus:
	default:
	}
	select {
	case a.proxyRelayStatus <- failed:
	default:
	}
}

// publishProxyRelayStatus serializes immediate relay failure and recovery updates.
func (a *Agent) publishProxyRelayStatus(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case failed := <-a.proxyRelayStatus:
			stage, severity, message := proxyRelayUIStatus(failed)
			if err := a.sendUIStatus(stage, severity, message); err != nil {
				a.verbosef("! Could not update UI proxy relay status: %v", err)
			}
		}
	}
}

// proxyRelayUIStatus maps one relay transition to bounded renderer status fields.
func proxyRelayUIStatus(failed bool) (stage, severity, message string) {
	if failed {
		return "proxy_connection_lost", "critical", "Connection to the proxy lost — reconnecting automatically"
	}
	return "proxy_connection_restored", "success", "Connection to the proxy restored"
}

// expectedProxyRelayClosure identifies clean shutdown and idle-timeout outcomes.
func expectedProxyRelayClosure(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}

// logProxyRelayFailure reports the first relay failure in each interval and
// counts suppressed repeats to prevent a local connection flood from filling logs.
func (a *Agent) logProxyRelayFailure(operation string, err error) {
	now := time.Now()
	a.proxyRelayLogMu.Lock()
	if !a.proxyRelayLastLog.IsZero() && now.Sub(a.proxyRelayLastLog) < proxyRelayFailureLogInterval {
		a.proxyRelaySuppressed++
		a.proxyRelayLogMu.Unlock()
		return
	}
	suppressed := a.proxyRelaySuppressed
	a.proxyRelayLastLog = now
	a.proxyRelaySuppressed = 0
	a.proxyRelayLogMu.Unlock()
	a.infof("! Proxy relay connection failed operation=%s error=%v suppressed=%d", operation, err, suppressed)
}
