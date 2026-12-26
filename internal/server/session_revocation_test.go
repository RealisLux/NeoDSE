// File purpose: Rejects established session authority after durable credential rotation or deletion.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
)

// TestCancelledCredentialLookupDoesNotRevokeSession keeps request cancellation
// from changing another client's live agent authority. Every later lookup must
// still check the persistent credential before accepting the cached session.
func TestCancelledCredentialLookupDoesNotRevokeSession(t *testing.T) {
	for _, failure := range []string{"cancelled", "deadline"} {
		for _, change := range []string{"unchanged", "rotated", "deleted"} {
			t.Run(failure+"/"+change, func(t *testing.T) {
				s := testServerWithAgents(t, Config{}, "display")
				old := s.sessions["display"]
				relay := &displayRelay{agentID: "display", streamID: "viewer", session: old, done: make(chan struct{})}
				s.displayRelays[relay.agentID] = relay
				var ctx context.Context
				var cancel context.CancelFunc
				if failure == "cancelled" {
					ctx, cancel = context.WithCancel(context.Background())
					cancel()
				} else {
					ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				}
				defer cancel()
				if s.authenticatedSession(ctx, "display") != nil {
					t.Fatal("cancelled lookup granted session authority")
				}
				if s.sessions["display"] != old {
					t.Fatal("cancelled lookup revoked a valid session")
				}
				select {
				case <-relay.done:
					t.Fatal("cancelled lookup closed another client's display relay")
				default:
				}
				var err error
				switch change {
				case "rotated":
					err = enrollTestKey(context.Background(), s.store, "display", strings.Repeat("cd", 32), true, time.Now())
				case "deleted":
					err = s.store.RemoveAgent(context.Background(), testTenant, "display")
				}
				if err != nil {
					t.Fatal(err)
				}
				current := s.sessionFor("display")
				if change == "unchanged" {
					if current != old {
						t.Fatal("fresh authoritative lookup did not recover valid session")
					}
				} else {
					if current != nil || s.sessions["display"] != nil {
						t.Fatal("fresh lookup accepted a revoked credential")
					}
					select {
					case <-relay.done:
					default:
						t.Fatal("fresh lookup retained a revoked display relay")
					}
				}
				if old.nextSend != 0 || old.lastReceived != 0 {
					t.Fatal("credential lookup advanced protocol state")
				}
			})
		}
	}
}

// TestCancelledAgentProjectionReturnsError rejects partial offline projections
// while preserving independently authenticated agent sessions.
func TestCancelledAgentProjectionReturnsError(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "display")
	old := s.sessions["display"]
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	states, err := s.loadAgentStates(ctx, testTenant)
	if !errors.Is(err, context.Canceled) || len(states) != 0 {
		t.Fatalf("cancelled projection states=%v error=%v", states, err)
	}
	if s.sessionFor("display") != old {
		t.Fatal("cancelled projection revoked an agent session")
	}
}

// TestRotatedCredentialRejectsEstablishedSession covers every authenticated frame family.
func TestRotatedCredentialRejectsEstablishedSession(t *testing.T) {
	for _, operation := range []string{"status", "receipt", "hardware", "desired", "projection"} {
		t.Run(operation, func(t *testing.T) {
			const id = "display"
			s := testServerWithAgents(t, Config{}, id)
			old := s.sessions[id]
			ctx := context.Background()
			now := time.Now().UTC()
			status := protocol.Status{Protocol: protocol.Version, SessionID: old.id, Sequence: 1,
				AgentID: id, Hostname: "before", Version: "test", Status: "online",
				StartedAt: now.Add(-time.Hour).Format(time.RFC3339), Timestamp: now.Format(time.RFC3339Nano)}
			if err := s.store.SaveStatus(ctx, testTenant, status, now); err != nil {
				t.Fatal(err)
			}
			records, err := s.store.CreateCommand(ctx, testTenant, "event", "test", []string{id}, instruction.NewCommand(instruction.RebootCommand{}), now, now.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			// A separate database handle models the root provisioning process.
			maintenance, err := store.Open(ctx, s.config.Server.Database, testDatabaseKey)
			if err != nil {
				t.Fatal(err)
			}
			defer maintenance.Close()
			if err := enrollTestKey(ctx, maintenance, id, strings.Repeat("cd", 32), true, now); err != nil {
				t.Fatal(err)
			}
			sent := 0
			s.sendOverride = func(string, protocol.Frame) error { sent++; return nil }
			switch operation {
			case "status":
				status.Hostname = "after-rotation"
				status.Signature, _ = protocol.SignStatus(status, old.keys[keyderivation.TransportStatus])
				s.receiveDirect(id, mustJSON(t, protocol.Frame{Type: "status", Payload: mustJSON(t, status)}))
				statuses, err := s.store.AgentStatuses(ctx, testTenant)
				if err != nil || len(statuses) != 1 || statuses[0].Hostname != "" {
					t.Fatal("old session persisted status after rotation")
				}
			case "receipt":
				r := protocol.Receipt{Protocol: protocol.Version, SessionID: old.id, Sequence: 1, AgentID: id,
					EventID: "event", Status: "completed", Operation: "reboot", Timestamp: now.Format(time.RFC3339Nano)}
				r.Signature, _ = protocol.SignReceipt(r, old.keys[keyderivation.TransportReceipt])
				if err := s.handleReceipt(id, mustJSON(t, r)); err == nil {
					t.Fatal("old receipt accepted after rotation")
				}
			case "hardware":
				s.deliverToSession(records[0], s.sessionFor(records[0].AgentID))
				event, err := s.store.Event(ctx, testTenant, "event")
				if err != nil || event.Deliveries[0].Status != "rejected" {
					t.Fatal("revoked session accepted hardware action")
				}
			case "desired":
				record, err := s.store.DesiredState(ctx, testTenant, id)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.publishDesiredState(record, "event"); err == nil {
					t.Fatal("state sent to revoked session")
				}
			case "projection":
				states, err := s.loadAgentStates(ctx, testTenant)
				if err != nil || len(states) != 1 || states[0].IsAuthenticated {
					t.Fatal("revoked session presented as authenticated")
				}
			}
			if sent != 0 || old.lastReceived != 0 {
				t.Fatal("revoked session advanced protocol state")
			}
		})
	}
}

// TestEstablishedSessionFailsClosedWithoutCredentialAuthority covers deletion and store failure.
func TestEstablishedSessionFailsClosedWithoutCredentialAuthority(t *testing.T) {
	for _, failure := range []string{"deleted", "unavailable"} {
		t.Run(failure, func(t *testing.T) {
			s := testServerWithAgents(t, Config{}, "display")
			if failure == "deleted" {
				if err := s.store.RemoveAgent(context.Background(), testTenant, "display"); err != nil {
					t.Fatal(err)
				}
			} else if err := s.store.Close(); err != nil {
				t.Fatal(err)
			}
			if s.sessionFor("display") != nil {
				t.Fatal("session survived loss of credential authority")
			}
			if s.sessions["display"] != nil {
				t.Fatal("invalid session retained")
			}
		})
	}
}

// TestFreshHandshakeUsesRotatedCredential binds the new session to the replacement public key.
func TestFreshHandshakeUsesRotatedCredential(t *testing.T) {
	const id = "display"
	s := testServerWithAgents(t, Config{}, id)
	fingerprint := strings.Repeat("cd", 32)
	if err := enrollTestKey(context.Background(), s.store, id, fingerprint, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	channelKey := bytes.Repeat([]byte{0xef}, 32)
	key, _ := keyderivation.Derive(channelKey, id, keyderivation.TransportHandshake)
	hello := protocol.Hello{Protocol: protocol.Version, AgentID: id, Version: "test", ClientNonce: strings.Repeat("12", 32), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	hello.Signature, _ = protocol.SignHello(hello, key)
	s.clearSession(id, s.sessions[id])
	var sent []string
	s.sendOverride = func(_ string, frame protocol.Frame) error { sent = append(sent, frame.Type); return nil }
	if err := s.handleHello(id, "", mustJSON(t, hello), channelKey, key, fingerprint); err != nil {
		t.Fatal(err)
	}
	current := s.sessionFor(id)
	if current == nil || current.credential != fingerprint {
		t.Fatal("new credential did not establish authority")
	}
	if len(sent) < 2 || sent[0] != "welcome" || sent[1] != "desired_state" {
		t.Fatalf("missing authenticated reconciliation: %v", sent)
	}
}

// TestRotationDuringWelcomeCannotPublishSession closes the final handshake race.
func TestRotationDuringWelcomeCannotPublishSession(t *testing.T) {
	const id = "display"
	s := testServerWithAgents(t, Config{}, id)
	channelKey := bytes.Repeat([]byte{0xab}, 32)
	key, _ := keyderivation.Derive(channelKey, id, keyderivation.TransportHandshake)
	hello := protocol.Hello{Protocol: protocol.Version, AgentID: id, Version: "test", ClientNonce: strings.Repeat("12", 32), Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	hello.Signature, _ = protocol.SignHello(hello, key)
	s.clearSession(id, s.sessions[id])
	s.sendOverride = func(_ string, frame protocol.Frame) error {
		if frame.Type != "welcome" {
			t.Fatal("revoked handshake published agent content")
		}
		return enrollTestKey(context.Background(), s.store, id, strings.Repeat("cd", 32), true, time.Now())
	}
	if err := s.handleHello(id, "", mustJSON(t, hello), channelKey, key, enrolledKey(t, s, id)); err == nil {
		t.Fatal("handshake survived rotation during welcome")
	}
	if s.sessionFor(id) != nil {
		t.Fatal("stale handshake remained usable")
	}
}
