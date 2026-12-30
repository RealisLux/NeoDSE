// File purpose: Verifies transport keepalives remain responsive during ordered hardware execution.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// TestTransportReaderBoundsPendingWork fills each queue budget exactly, then
// checks that rejecting one more frame leaves the accounting intact.
func TestTransportReaderBoundsPendingWork(t *testing.T) {
	const raw = `{"type":"command","payload":{}}`
	for _, scenario := range []struct {
		name, reason string
		kind         websocket.MessageType
		queuedBytes  int64
		accepted     int
	}{
		{"binary", "expected a control text message", websocket.MessageBinary, 0, 0},
		{"frames", "frame capacity", websocket.MessageText, 0, transportInboundFrames},
		{"bytes", "byte capacity", websocket.MessageText, transportInboundBytes - int64(len(raw)), 1},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				for range scenario.accepted + 1 {
					if err := ws.Write(context.Background(), scenario.kind, []byte(raw)); err != nil {
						return
					}
				}
			}))
			defer fixture.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ws, _, err := websocket.Dial(ctx, fixture.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.CloseNow()
			frames := make(chan inboundFrame, transportInboundFrames)
			var queuedBytes atomic.Int64
			queuedBytes.Store(scenario.queuedBytes)
			err = readTransportFrames(ctx, ws, frames, &queuedBytes)
			if err == nil || !strings.Contains(err.Error(), scenario.reason) {
				t.Fatalf("unbounded input returned %v", err)
			}
			wantBytes := scenario.queuedBytes + int64(scenario.accepted*len(raw))
			if got := queuedBytes.Load(); got != wantBytes || len(frames) != scenario.accepted {
				t.Fatalf("queued %d bytes in %d new frames, want %d bytes and %d new frames", got, len(frames), wantBytes, scenario.accepted)
			}
		})
	}
}

// Hardware operations must run in order without blocking pongs or revocation.
func TestTransportKeepaliveDuringHardwareCommand(t *testing.T) {
	agent, _ := newSessionAgent(t)
	agent.clearSession()
	entered := make(chan instruction.DisplayOperation, 2)
	release := make(chan struct{}, 1)
	agent.displayController = func(operation instruction.DisplayOperation) error {
		entered <- operation
		<-release
		return nil
	}
	pong := make(chan *websocket.Conn, 1)
	serverErrors := make(chan error, 1)
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			serverErrors <- err
			return
		}
		defer ws.CloseNow()
		channelKey, err := device.ChannelKey(r.TLS)
		if err == nil {
			err = serveHardwareKeepaliveFixture(ws, agent, pong, channelKey)
		}
		if err != nil {
			serverErrors <- err
		}
	}))
	defer fixture.Close()
	agent.client = fixture.Client()
	agent.config.Transport.URL = "ws" + strings.TrimPrefix(fixture.URL, "http")
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- agent.runSession(ctx) }()
	defer func() {
		close(release)
		cancel()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Error("transport session did not release its workers")
		}
	}()
	select {
	case operation := <-entered:
		if operation != instruction.DisplayOn {
			t.Fatalf("first command=%s", operation)
		}
	case err := <-serverErrors:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("hardware command did not start")
	}
	var controller *websocket.Conn
	select {
	case controller = <-pong:
	case err := <-serverErrors:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("hardware operation blocked transport pong handling")
	}
	select {
	case operation := <-entered:
		t.Fatalf("subsequent command=%s ran before the first completed", operation)
	default:
	}
	release <- struct{}{}
	select {
	case operation := <-entered:
		if operation != instruction.DisplayOff {
			t.Fatalf("second command=%s", operation)
		}
	case err := <-serverErrors:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("subsequent command was not executed")
	}
	session, _ := agent.sessionContext()
	_ = controller.CloseNow()
	select {
	case <-session.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("blocked hardware delayed cancellation of session requests")
	}
}

// serveHardwareKeepaliveFixture performs a real signed handshake and sends two
// ordered operations plus a ping whose reply must arrive before hardware resumes.
func serveHardwareKeepaliveFixture(ws *websocket.Conn, agent *Agent, pong chan<- *websocket.Conn, channelKey []byte) error {
	var raw json.RawMessage
	if err := wsjson.Read(context.Background(), ws, &raw); err != nil {
		return err
	}
	var frame protocol.Frame
	var hello protocol.Hello
	if err := protocol.Decode(raw, &frame); err != nil {
		return err
	}
	if err := protocol.Decode(frame.Payload, &hello); err != nil {
		return err
	}
	handshake, err := keyderivation.Derive(channelKey, agent.config.Agent.ID, keyderivation.TransportHandshake)
	if err != nil {
		return err
	}
	welcome := protocol.Welcome{Settings: testInitialSettings(), Protocol: protocol.Version, AgentID: agent.config.Agent.ID,
		ClientNonce: hello.ClientNonce, ServerNonce: strings.Repeat("22", 32),
		SessionID: strings.Repeat("33", 16), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	welcome.Signature, err = protocol.SignWelcome(welcome, handshake)
	if err != nil {
		return err
	}
	key, err := keyderivation.DeriveSession(channelKey, agent.config.Agent.ID, welcome.ClientNonce, welcome.ServerNonce, keyderivation.TransportCommand)
	if err != nil {
		return err
	}
	send := func(kind string, value any) error {
		payload, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return wsjson.Write(context.Background(), ws, protocol.Frame{Type: kind, Payload: payload})
	}
	if err := send("welcome", welcome); err != nil {
		return err
	}
	for index, operation := range []instruction.DisplayOperation{instruction.DisplayOn, instruction.DisplayOff} {
		now := time.Now().UTC()
		command := protocol.Command{Protocol: protocol.Version, AgentID: agent.config.Agent.ID,
			SessionID: welcome.SessionID, Sequence: uint64(index + 1), EventID: fmt.Sprintf("hardware-%d", index),
			Timestamp: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
			Command: instruction.NewCommand(instruction.DisplayCommand{Operation: operation})}
		command.Signature, err = protocol.SignCommand(command, key)
		if err != nil {
			return err
		}
		if err := send("command", command); err != nil {
			return err
		}
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			if _, _, err := ws.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	defer func() { _ = ws.CloseNow(); <-readerDone }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	err = ws.Ping(ctx)
	cancel()
	if err != nil {
		return err
	}
	pong <- ws
	<-readerDone
	return nil
}

// commandReceipts captures signed receipts on a live control session.
func commandReceipts(t *testing.T, agent *Agent) <-chan protocol.Frame {
	t.Helper()
	frames := make(chan protocol.Frame, 4)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			var raw json.RawMessage
			var frame protocol.Frame
			if wsjson.Read(context.Background(), ws, &raw) != nil || protocol.Decode(raw, &frame) != nil {
				return
			}
			frames <- frame
		}
	}))
	t.Cleanup(fixture.Close)
	ws, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(fixture.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	agent.connection.Store(newAgentConnection(t.Context(), ws))
	return frames
}

func TestLegacyVolumeCommandReportsUnsupported(t *testing.T) {
	agent, key := newSessionAgent(t)
	frames := commandReceipts(t, agent)
	now := time.Now().UTC()
	message := protocol.Command{
		Protocol: protocol.Version, SessionID: "session-1", Sequence: 1, EventID: "legacy",
		AgentID: agent.config.Agent.ID, Timestamp: now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
	}
	const legacy = `{"type":"display_volume","payload":{"level":42}}`
	if err := json.Unmarshal([]byte(legacy), &message.Command); err != nil {
		t.Fatal(err)
	}
	if encoded, err := json.Marshal(message.Command); err != nil || string(encoded) != legacy {
		t.Fatalf("legacy wire encoding=%s error=%v", encoded, err)
	}
	message.Signature, _ = protocol.SignCommand(message, key)
	if err := agent.handleCommand(message); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-frames:
		var receipt protocol.Receipt
		if frame.Type != "receipt" || json.Unmarshal(frame.Payload, &receipt) != nil ||
			receipt.EventID != "legacy" || receipt.Status != "unsupported" || receipt.Operation != "display_volume" || receipt.Value != "" {
			t.Fatalf("legacy command frame=%s %s", frame.Type, frame.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("legacy command was not reported")
	}
	if agent.verifyCommand(message) != commandRejected {
		t.Fatal("replayed legacy command was accepted")
	}
}

// TestExpiredCommandIsReportedWithoutResettingSession reports an authentic
// command that arrived too late instead of dropping the control session.
func TestExpiredCommandIsReportedWithoutResettingSession(t *testing.T) {
	agent, key := newSessionAgent(t)
	executed := false
	agent.displayController = func(instruction.DisplayOperation) error { executed = true; return nil }
	frames := commandReceipts(t, agent)

	now := time.Now().UTC()
	message := protocol.Command{
		Protocol: protocol.Version, SessionID: "session-1", Sequence: 1, EventID: "late",
		AgentID: agent.config.Agent.ID, Timestamp: now.Add(-2 * time.Minute).Format(time.RFC3339Nano),
		ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano),
		Command:   instruction.NewCommand(instruction.DisplayCommand{Operation: instruction.DisplayMute}),
	}
	message.Signature, _ = protocol.SignCommand(message, key)
	if err := agent.handleCommand(message); err != nil {
		t.Fatalf("expired authentic command reset the session: %v", err)
	}
	if executed {
		t.Fatal("expired command was executed")
	}
	select {
	case frame := <-frames:
		var receipt protocol.Receipt
		if frame.Type != "receipt" || json.Unmarshal(frame.Payload, &receipt) != nil ||
			receipt.EventID != "late" || receipt.Status != "expired" || receipt.Operation != "display" {
			t.Fatalf("expired command frame=%s %s", frame.Type, frame.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expired command was not reported")
	}
	if agent.verifyCommand(message) != commandRejected {
		t.Fatal("replayed expired command was not rejected by the session sequence")
	}
}
