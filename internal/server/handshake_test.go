// File purpose: Verifies controller-agent handshake authentication and safe failure classification.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
)

// TestHandleHelloAcceptsChannelBoundSignature verifies that the hello signature uses this connection’s TLS exporter.
func TestHandleHelloAcceptsChannelBoundSignature(t *testing.T) {
	const agentID = "display-01"
	channelKey := bytes.Repeat([]byte{0xab}, 32)
	controller := testServerWithAgents(t, Config{}, agentID)
	controller.clearSession(agentID, controller.sessions[agentID])
	var sent []protocol.Frame
	controller.sendOverride = func(gotAgentID string, frame protocol.Frame) error {
		if gotAgentID != agentID {
			t.Fatalf("frame target = %s, want %s", gotAgentID, agentID)
		}
		sent = append(sent, frame)
		return nil
	}
	handshakeKey, err := keyderivation.Derive(channelKey, agentID, keyderivation.TransportHandshake)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	hello := protocol.Hello{Protocol: protocol.Version, AgentID: agentID, Version: "1.0.0", ClientNonce: hex.EncodeToString(nonce), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	hello.Signature, err = protocol.SignHello(hello, handshakeKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.handleHello(agentID, "", mustJSON(t, hello), channelKey, handshakeKey, enrolledKey(t, controller, agentID)); err != nil {
		t.Fatal(err)
	}
	if len(sent) < 1 || sent[0].Type != "welcome" {
		t.Fatalf("first controller frame = %#v, want welcome", sent)
	}
}

// TestHandleHelloRejectsSignatureFromAnotherConnection checks that a signature from a different TLS connection is refused.
func TestHandleHelloRejectsSignatureFromAnotherConnection(t *testing.T) {
	const agentID = "display-01"
	channelKey := bytes.Repeat([]byte{0xab}, 32)
	otherChannelKey := bytes.Repeat([]byte{0xcd}, 32)
	controllerKey, _ := keyderivation.Derive(channelKey, agentID, keyderivation.TransportHandshake)
	agentKey, _ := keyderivation.Derive(otherChannelKey, agentID, keyderivation.TransportHandshake)
	hello := protocol.Hello{Protocol: protocol.Version, AgentID: agentID, Version: "1.0.0", ClientNonce: strings.Repeat("12", 32), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	hello.Signature, _ = protocol.SignHello(hello, agentKey)
	controller := newServer(Config{}, "test")
	if err := controller.handleHello(agentID, "", mustJSON(t, hello), channelKey, controllerKey, ""); err == nil || !strings.Contains(err.Error(), "hello authentication failed") {
		t.Fatalf("cross-connection signature = %v", err)
	}
}

// TestHandleHelloRejectsActiveSession preserves handshake capacity for unrelated agents.
func TestHandleHelloRejectsActiveSession(t *testing.T) {
	channelKey := bytes.Repeat([]byte{0xab}, 32)
	controller := testServerWithAgents(t, Config{}, "display-01", "display-02")
	controller.clearSessions()
	controller.helloReplay = replay.New(2*time.Minute, 2)
	controller.sendOverride = func(string, protocol.Frame) error { return nil }
	hello := func(agentID, connectionID, nonce string) error {
		key, err := keyderivation.Derive(channelKey, agentID, keyderivation.TransportHandshake)
		if err != nil {
			t.Fatal(err)
		}
		message := protocol.Hello{Protocol: protocol.Version, AgentID: agentID, Version: "1.0.0", ClientNonce: strings.Repeat(nonce, 32), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
		message.Signature, err = protocol.SignHello(message, key)
		if err != nil {
			t.Fatal(err)
		}
		return controller.handleHello(agentID, connectionID, mustJSON(t, message), channelKey, key, enrolledKey(t, controller, agentID))
	}
	if err := hello("display-01", "connection-01", "11"); err != nil {
		t.Fatal(err)
	}
	active := controller.sessionFor("display-01")
	if err := hello("display-01", "connection-01", "22"); err == nil {
		t.Fatal("fresh hello replaced an active session and consumed shared replay capacity")
	}
	if controller.sessionFor("display-01") != active {
		t.Fatal("rejected hello changed session authority")
	}
	if err := hello("display-02", "connection-02", "33"); err != nil {
		t.Fatalf("rejected rehandshake exhausted another agent's replay capacity: %v", err)
	}
}

// TestHandleHelloAcceptsFreshConnection preserves normal recovery after disconnection.
func TestHandleHelloAcceptsFreshConnection(t *testing.T) {
	const agentID = "display-01"
	channelKey := bytes.Repeat([]byte{0xab}, 32)
	controller := testServerWithAgents(t, Config{}, agentID)
	controller.clearSession(agentID, controller.sessions[agentID])
	controller.sendOverride = func(string, protocol.Frame) error { return nil }
	key, _ := keyderivation.Derive(channelKey, agentID, keyderivation.TransportHandshake)
	var previous *agentSession
	for index, nonce := range []string{"11", "22"} {
		connectionID := "connection-" + nonce
		message := protocol.Hello{Protocol: protocol.Version, AgentID: agentID, Version: "1.0.0", ClientNonce: strings.Repeat(nonce, 32), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
		message.Signature, _ = protocol.SignHello(message, key)
		if err := controller.handleHello(agentID, connectionID, mustJSON(t, message), channelKey, key, enrolledKey(t, controller, agentID)); err != nil {
			t.Fatalf("connection %d: %v", index, err)
		}
		current := controller.sessionFor(agentID)
		if current == nil || current == previous {
			t.Fatal("new connection did not receive fresh session authority")
		}
		previous = current
		controller.clearRouteSession(agentID, connectionID)
	}
}

// TestHandleHelloIsolatesReplayCapacity bounds a reconnecting identity while
// preserving replay checks and handshake capacity for a different agent.
func TestHandleHelloIsolatesReplayCapacity(t *testing.T) {
	channelKey := bytes.Repeat([]byte{0xab}, 32)
	controller := testServerWithAgents(t, Config{}, "display-01", "display-02")
	controller.clearSessions()
	controller.helloReplay = replay.New(2*time.Minute, helloReplayPerAgent+1)
	controller.sendOverride = func(string, protocol.Frame) error { return nil }
	hello := func(agentID string, index int) error {
		key, err := keyderivation.Derive(channelKey, agentID, keyderivation.TransportHandshake)
		if err != nil {
			t.Fatal(err)
		}
		message := protocol.Hello{Protocol: protocol.Version, AgentID: agentID, Version: "1.0.0", ClientNonce: fmt.Sprintf("%064x", index), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
		message.Signature, err = protocol.SignHello(message, key)
		if err != nil {
			t.Fatal(err)
		}
		connectionID := fmt.Sprintf("connection-%d", index)
		err = controller.handleHello(agentID, connectionID, mustJSON(t, message), channelKey, key, enrolledKey(t, controller, agentID))
		controller.clearRouteSession(agentID, connectionID)
		return err
	}
	for index := range helloReplayPerAgent {
		if err := hello("display-01", index); err != nil {
			t.Fatalf("reconnection %d: %v", index, err)
		}
	}
	if err := hello("display-01", helloReplayPerAgent); !errors.Is(err, replay.ErrFull) {
		t.Fatalf("agent exceeded its retained nonce quota: %v", err)
	}
	if err := hello("display-02", 0); err != nil {
		t.Fatalf("another identity lost handshake capacity: %v", err)
	}
}

// clearSessions starts handshake tests with enrolled but disconnected devices.
func (s *Server) clearSessions() {
	s.mu.Lock()
	for id := range s.sessions {
		s.removeSessionLocked(id)
	}
	s.mu.Unlock()
}
