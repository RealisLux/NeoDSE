// File purpose: Wires the display agent lifecycle and authenticated transport session.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package agent implements the NeoDSE display agent. It authenticates one
// controller session at a time, applies desired state and transient commands
// through the local renderer, HDMI-CEC and serial peripherals, and relays web
// content and the read-only display view.
package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/RealisLux/NeoDSE/internal/cli"
	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/RealisLux/NeoDSE/internal/wire"
	"github.com/coder/websocket"
)

const (
	// Authenticated power commands and output settings select fixed systemd actions.
	exitReboot        cli.ExitStatus = 80
	exitPowerOff      cli.ExitStatus = 81
	exitRestartWeston cli.ExitStatus = 82

	commandReplayWindow    = 5 * time.Minute
	transportRetryMax      = 15 * time.Second
	transportDialTimeout   = 10 * time.Second
	transportPingInterval  = 10 * time.Second
	transportPongTimeout   = 45 * time.Second
	transportWriteTimeout  = 15 * time.Second
	stableTransportSession = time.Minute
	transportInboundFrames = 128
	transportInboundBytes  = 8 << 20
)

// Run loads agent configuration and maintains transport sessions until cancellation.
func Run(ctx context.Context, args []string, buildVersion string) error {
	if buildVersion == "" {
		buildVersion = "dev"
	}
	if len(args) == 1 && args[0] == "journal-stream" {
		return streamJournal(ctx)
	}
	if len(args) > 0 && provisionCommands.Contains(args[0]) {
		return runProvisionCommand(ctx, args, buildVersion)
	}
	opts, err := cli.Parse("neodse-agent", config.DefaultAgentPath, args, provisionCommands)
	if err != nil {
		return err
	}
	path := opts.ConfigPath
	cfg, err := config.LoadAgent(path)
	if err != nil {
		return fmt.Errorf("load agent configuration: %w", err)
	}
	client, expires, err := device.Client(cfg.Agent)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	a := &Agent{
		ctx: ctx, config: cfg, client: client, commandKeys: replay.New(commandReplayWindow, 4096),
		started: time.Now(), version: buildVersion, verbose: opts.Verbose, debug: opts.Debug,
	}
	defer func() {
		cancel()
		a.cancelReconnectReload()
		a.workers.Wait()
		a.closeCEC()
	}()
	// The packaged service owns a dedicated volatile directory. Standalone
	// agents without systemd must never request a host service restart.
	if os.Getenv("RUNTIME_DIRECTORY") == "/run/neodse-output" {
		a.outputDir = "/run/neodse-output"
	}
	packaged := os.Getenv("STATE_DIRECTORY") == agentStateDir
	if packaged {
		a.restoreCache(agentStateDir)
	}
	a.workers.Go(func() { a.watchIdentity(ctx, expires, packaged && managedIdentity(path, cfg.Agent), cancel) })
	// Release Weston as soon as local configuration is ready, even offline.
	if err := notifyLocalReady(os.Getenv("NOTIFY_SOCKET")); err != nil {
		return err
	}
	if err := a.awaitEnrollment(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	a.settingsWake = make(chan struct{}, 1)
	a.workers.Go(func() { a.soundWorker(ctx) })
	a.startVNCAuthSupervisor(ctx)
	if err := a.startProxyRelay(ctx); err != nil {
		return err
	}
	a.workers.Go(func() { a.initializeUI(ctx) })
	a.workers.Go(func() { a.heartbeat(ctx) })
	backoff := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		a.sessionProgress = false
		if err := a.runSession(ctx); err != nil && ctx.Err() == nil {
			if err == errEnrollmentChanged {
				if a.discardSettings() {
					return exitRestartWeston
				}
				// The packaged agent restarts into enrollment. Drop previous content too.
				_ = a.sendUICommand(uiCommandRequest{Command: "restart"})
				return nil
			}
			if err == exitReboot || err == exitPowerOff || err == exitRestartWeston {
				return err
			}
			a.infof("! Transport disconnected: %v", err)
		}
		backoff = resetTransportBackoff(backoff, time.Since(started), a.sessionProgress)
		a.updateControlConnectionStatus()
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, transportRetryMax)
	}
	return nil
}

// Only the packaged service runs privileged identity preparation on restart.
// If the current certificate already needs renewal at startup, warn without
// triggering a restart loop. Check wall time daily to tolerate clock changes.
func (a *Agent) watchIdentity(ctx context.Context, expires time.Time, managed bool, restart context.CancelFunc) {
	daily := time.NewTicker(24 * time.Hour)
	defer daily.Stop()
	startup := true
	for time.Until(expires) > renewIdentityBefore {
		select {
		case <-ctx.Done():
			return
		case <-daily.C:
			startup = false
		}
	}
	if managed && !startup {
		a.infof("| Restarting agent to renew device certificate")
		restart()
	} else {
		a.infof("! Device certificate expires %s, renew it and restart the agent", expires.UTC().Format(time.RFC3339))
	}
}

// resetTransportBackoff restores prompt retries after authenticated application
// traffic or a stable session; unsuccessful attempts retain bounded backoff.
func resetTransportBackoff(current, sessionDuration time.Duration, progressed bool) time.Duration {
	if progressed || sessionDuration >= stableTransportSession {
		return time.Second
	}
	return current
}

// runSession authenticates one transport connection and processes typed frames until disconnect.
func (a *Agent) runSession(ctx context.Context) error {
	ws, channelKey, err := a.openTransportConnection(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	connection := newAgentConnection(ctx, ws)
	defer func() {
		a.connection.Store(nil)
		cancel(nil)
		_ = ws.CloseNow()
		<-connection.done
		a.clearSession()
		clear(channelKey)
	}()
	handshakeTimer := time.AfterFunc(transportDialTimeout, func() { _ = ws.CloseNow() })
	defer handshakeTimer.Stop()
	hello, handshakeKey, err := a.sendHello(connection, channelKey)
	defer clear(handshakeKey)
	if err != nil {
		return err
	}
	frames := make(chan inboundFrame, transportInboundFrames)
	readerDone := make(chan struct{})
	var queuedBytes atomic.Int64
	go func() {
		defer close(readerDone)
		defer connection.ws.CloseNow()
		cancel(readTransportFrames(ctx, ws, frames, &queuedBytes))
	}()
	defer func() {
		_ = connection.ws.CloseNow()
		<-readerDone
	}()
	// Coalesce edits and stagger tenant-wide restarts without blocking frames.
	var outputDue <-chan time.Time
	for {
		var incoming inboundFrame
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-outputDue:
			outputDue = nil
			if ctx.Err() == nil && a.stageOutput() {
				return exitRestartWeston
			}
			if a.outputChangeNeeded() {
				outputDue = time.After(30 * time.Second)
			}
			continue
		case incoming = <-frames:
		}
		queuedBytes.Add(-incoming.bytes)
		// A buffered frame may win the select after disconnect.
		if err := context.Cause(ctx); err != nil {
			return err
		}
		frame := incoming.frame
		if frame.Type == "welcome" {
			// The bounded welcome handler either authenticates or ends this session.
			// Its later UI status update must not consume the handshake timeout.
			handshakeTimer.Stop()
			if err := a.acceptWelcome(ctx, frame.Payload, hello, handshakeKey, channelKey); err != nil {
				return err
			}
			clear(channelKey)
			clear(handshakeKey)
			a.connection.Store(connection)
		} else if err := a.handleTransportFrame(frame); err != nil {
			if err == exitReboot || err == exitPowerOff {
				// The signed acceptance was written. Finish the close handshake
				// while the reader is still processing control frames.
				_ = connection.ws.Close(websocket.StatusNormalClosure, "host power requested")
			}
			return err
		}
		if frame.Type == "welcome" || frame.Type == "settings" {
			outputDue = nil
			if a.outputChangeNeeded() {
				outputDue = time.After(time.Second + randomDelay(9*time.Second))
			}
		}
		if frame.Type != "welcome" {
			a.sessionProgress = true
		}
	}
}

// inboundFrame accounts for the encoded bytes retained by one ordered request.
type inboundFrame struct {
	frame protocol.Frame
	bytes int64
}

// readTransportFrames keeps processing WebSocket control traffic while ordered
// command execution waits on hardware or the UI. Saturation ends the connection.
func readTransportFrames(ctx context.Context, ws *websocket.Conn, frames chan<- inboundFrame, queuedBytes *atomic.Int64) error {
	for {
		kind, raw, err := ws.Read(ctx)
		if err != nil {
			return err
		}
		if kind != websocket.MessageText {
			return errors.New("expected a control text message")
		}
		var frame protocol.Frame
		if err := protocol.Decode(raw, &frame); err != nil {
			return errors.New("invalid transport frame")
		}
		size := int64(len(raw))
		if queuedBytes.Add(size) > transportInboundBytes {
			queuedBytes.Add(-size)
			return errors.New("agent inbound byte capacity reached")
		}
		select {
		case frames <- inboundFrame{frame: frame, bytes: size}:
		default:
			queuedBytes.Add(-size)
			return errors.New("agent inbound frame capacity reached")
		}
	}
}

// openTransportConnection binds the handshake to this TLS connection.
func (a *Agent) openTransportConnection(ctx context.Context) (*websocket.Conn, []byte, error) {
	u, err := url.Parse(a.config.Transport.URL)
	if err != nil {
		return nil, nil, err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v2/control/" + url.PathEscape(a.config.Agent.ID)
	opts := &websocket.DialOptions{HTTPClient: a.client}
	ws, response, err := websocket.Dial(ctx, u.String(), opts)
	if err != nil {
		if response != nil && response.StatusCode == http.StatusForbidden && a.enrollmentChanged(ctx) {
			return nil, nil, errEnrollmentChanged
		}
		return nil, nil, err
	}
	channelKey, err := device.ChannelKey(response.TLS)
	if err != nil {
		_ = ws.CloseNow()
		return nil, nil, err
	}
	ws.SetReadLimit(wire.MaxFrameBytes)
	return ws, channelKey, nil
}

// sendHello creates and sends a fresh signed handshake initiation message.
func (a *Agent) sendHello(conn *agentConnection, channelKey []byte) (protocol.Hello, []byte, error) {
	hello := protocol.Hello{Protocol: protocol.Version, AgentID: a.config.Agent.ID, Version: a.version, ClientNonce: identity.RandomHex(32), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	handshakeKey, err := keyderivation.Derive(channelKey, a.config.Agent.ID, keyderivation.TransportHandshake)
	if err != nil {
		return protocol.Hello{}, nil, err
	}
	hello.Signature, err = protocol.SignHello(hello, handshakeKey)
	if err != nil {
		return protocol.Hello{}, nil, err
	}
	if err := conn.send("hello", hello, transportWriteTimeout); err != nil {
		return protocol.Hello{}, nil, err
	}
	return hello, handshakeKey, nil
}

func (a *Agent) handleTransportFrame(frame protocol.Frame) error {
	switch frame.Type {
	case "settings":
		return decodeFrame(frame.Payload, a.handleSettings)
	case "desired_state":
		return decodeFrame(frame.Payload, a.handleDesiredState)
	case "command":
		return decodeFrame(frame.Payload, a.handleCommand)
	case "diagnostics":
		return decodeFrame(frame.Payload, a.handleDiagnostics)
	case "display":
		return decodeFrame(frame.Payload, a.handleDisplay)
	default:
		return errors.New("unsupported transport frame type")
	}
}

func decodeFrame[T any](payload []byte, handle func(T) error) error {
	var message T
	if protocol.Decode(payload, &message) != nil {
		// Decoder errors can include untrusted field names.
		return errors.New("invalid transport payload")
	}
	return handle(message)
}

// acceptWelcome verifies freshness and authentication before installing session authority.
func (a *Agent) acceptWelcome(ctx context.Context, payload []byte, hello protocol.Hello, handshakeKey, channelKey []byte) error {
	var welcome protocol.Welcome
	if protocol.Decode(payload, &welcome) != nil || welcome.Protocol != protocol.Version || welcome.AgentID != a.config.Agent.ID || welcome.ClientNonce != hello.ClientNonce || len(welcome.SessionID) != 32 {
		return errors.New("invalid welcome message")
	}
	expected, err := protocol.SignWelcome(welcome, handshakeKey)
	if err != nil || !protocol.Verify(welcome.Signature, expected) {
		return errors.New("welcome authentication failed")
	}
	welcomeTime, err := time.Parse(time.RFC3339Nano, welcome.Timestamp)
	if err != nil || !replay.Fresh(welcomeTime, time.Now().UTC(), commandReplayWindow) {
		return errors.New("welcome timestamp is outside the accepted window")
	}
	if welcome.Settings == nil || !welcome.Settings.Valid() {
		return errors.New("missing or invalid initial display settings")
	}
	if err := a.installSession(ctx, channelKey, welcome.SessionID, welcome.ClientNonce, welcome.ServerNonce); err != nil {
		return fmt.Errorf("install transport session: %w", err)
	}
	a.applySettings(*welcome.Settings)
	// Install the new proxy credential even when reconciliation retains the playlist.
	// A missing renderer is retried through normal desired-state reconciliation.
	if err := a.sendProxyAuthToUI(); err != nil {
		a.debugf("! Could not install proxy session in UI: %v", err)
		a.retryRenderer()
	}
	a.transportConnected.Store(true)
	a.transportConnectedOnce.Store(true)
	a.infof("| Transport connected")
	a.updateControlConnectionStatus()
	return nil
}

// initializeUI prepares the renderer when its socket appears without delaying
// the agent's control connection on a headless host.
// Offline startup needs only the local relay; acceptWelcome installs credentials
// once authenticated. An already connected session restores them here as well.
func (a *Agent) initializeUI(ctx context.Context) {
	for ctx.Err() == nil {
		a.refreshSettings()
		if _, err := os.Stat(a.config.Agent.UISocket); err == nil &&
			a.sendProxyConfigToUI() == nil &&
			(!a.transportConnected.Load() || a.sendProxyAuthToUI() == nil) {
			a.updateControlConnectionStatus()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
