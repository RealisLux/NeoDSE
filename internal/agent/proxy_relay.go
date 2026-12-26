// File purpose: Routes UI proxy connections through the display's volatile loopback endpoint.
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

	"github.com/RealisLux/NeoDSE/internal/proxy"
	"github.com/RealisLux/NeoDSE/internal/relay"
	"github.com/coder/websocket"
)

const (
	proxyRelayConnections        = 64
	proxyRelayDialTimeout        = 10 * time.Second
	proxyRelayProbeTimeout       = 3 * time.Second
	proxyRelayFailureLogInterval = 30 * time.Second
)

// startProxyRelay selects one route at startup from trusted local configuration.
// A failed controller connection can never switch the relay to local egress.
func (a *Agent) startProxyRelay(ctx context.Context) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("start local proxy relay: %w", err)
	}
	a.proxyRelayURL = "http://" + listener.Addr().String()
	a.proxyRelayStatus = make(chan struct{}, 1)
	a.workers.Go(func() { a.publishProxyRelayStatus(ctx) })
	if a.config.LocalEgress.Enabled {
		a.infof("| Local egress enabled for browser content")
		a.workers.Go(func() {
			if err := proxy.ServeLocal(ctx, listener, a.config, a.client, proxyRelayConnections, a.localEgressSession); err != nil && ctx.Err() == nil {
				a.infof("! Local egress stopped: %v", err)
				a.setProxyRelayAvailability(false)
			}
		})
		return nil
	}
	a.workers.Go(func() {
		<-ctx.Done()
		_ = listener.Close()
	})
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
	ws, response, err := a.dialProxyRelay(dialCtx, upstreamAddress, sessionID)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			a.logProxyRelayFailure("upstream_dial", err)
			if response == nil || response.StatusCode == http.StatusBadGateway {
				a.setProxyRelayAvailability(false)
			}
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

func (a *Agent) dialProxyRelay(ctx context.Context, upstreamAddress, sessionID string) (*websocket.Conn, *http.Response, error) {
	opts := &websocket.DialOptions{HTTPClient: a.client, HTTPHeader: http.Header{"X-NeoDSE-Session": {sessionID}}}
	return websocket.Dial(ctx, strings.TrimRight(upstreamAddress, "/")+"/v2/content/"+a.config.Agent.ID, opts)
}

// probeProxyRelayRecovery runs only after a reported proxy failure. It lets
// the renderer recover even if a hidden page sends no further requests.
func (a *Agent) probeProxyRelayRecovery(ctx context.Context) {
	if a.config.LocalEgress.Enabled || !a.proxyRelayFailed.Load() {
		return
	}

	a.sessionMu.Lock()
	sessionID := a.sessionID
	a.sessionMu.Unlock()
	if sessionID == "" {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, proxyRelayProbeTimeout)
	defer cancel()
	ws, _, err := a.dialProxyRelay(probeCtx, a.config.Transport.URL, sessionID)
	if err != nil {
		return
	}
	_ = ws.CloseNow()
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if a.sessionID == sessionID {
		a.setProxyRelayAvailability(true)
	}
}

// setProxyRelayAvailability coalesces relay state transitions for the UI publisher.
func (a *Agent) setProxyRelayAvailability(available bool) {
	failed := !available
	if a.proxyRelayFailed.Swap(failed) == failed {
		return
	}
	select {
	case a.proxyRelayStatus <- struct{}{}:
	default:
	}
}

func (a *Agent) publishProxyRelayStatus(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.proxyRelayStatus:
			a.updateControlConnectionStatus()
		}
	}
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
