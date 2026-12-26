// File purpose: Exercises pre-send durable claims and offline hardware behavior.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/store"
)

// TestCommittedBroadcastFinishesAfterRequestCancellation keeps client disconnects
// from abandoning targets after the complete operation has committed to SQLite.
func TestCommittedBroadcastFinishesAfterRequestCancellation(t *testing.T) {
	for _, operation := range []struct {
		name, method, path, body, frameType string
	}{
		{"playlist", http.MethodPut, testBase + "/agents/broadcast/playlist", `{"urls":["https://display.example/page"]}`, "desired_state"},
		{"banner", http.MethodPost, testBase + "/agents/broadcast/banner", `{"message":"Maintenance","severity":"info","duration_seconds":30}`, "command"},
		{"border", http.MethodPost, testBase + "/agents/broadcast/border", `{"severity":"warning","duration_seconds":30}`, "command"},
	} {
		t.Run(operation.name, func(t *testing.T) {
			s := testServerWithAgents(t, Config{}, "display-a", "display-b")
			handler, token := testAPI(t, s)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			request := httptest.NewRequest(operation.method, operation.path, strings.NewReader(operation.body)).WithContext(ctx)
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Content-Type", "application/json")
			var mu sync.Mutex
			sent := make(map[string]string)
			s.sendOverride = func(agentID string, frame protocol.Frame) error {
				if frame.Type != operation.frameType {
					t.Errorf("unexpected frame type %q", frame.Type)
				}
				var metadata struct {
					EventID string `json:"event_id"`
				}
				if err := json.Unmarshal(frame.Payload, &metadata); err != nil {
					return err
				}
				mu.Lock()
				defer mu.Unlock()
				if _, duplicate := sent[agentID]; duplicate {
					t.Errorf("duplicate attempt for %s", agentID)
				}
				sent[agentID] = metadata.EventID
				if len(sent) == 1 {
					cancel()
				}
				return nil
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			s.dispatch.workers.Wait()
			if ctx.Err() == nil || response.Code != http.StatusAccepted || len(sent) != 2 {
				t.Fatalf("cancelled broadcast status=%d attempts=%v body=%s", response.Code, sent, response.Body.String())
			}
			var accepted struct {
				EventID string `json:"event_id"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &accepted); err != nil || accepted.EventID == "" {
				t.Fatalf("invalid accepted event: %s error=%v", response.Body.String(), err)
			}
			event, err := s.store.Event(context.Background(), testTenant, accepted.EventID)
			if err != nil || len(event.Targets) != 2 || len(event.Deliveries) != 2 {
				t.Fatalf("committed targets=%v deliveries=%v error=%v", event.Targets, event.Deliveries, err)
			}
			for _, delivery := range event.Deliveries {
				if sent[delivery.AgentID] != accepted.EventID {
					t.Fatalf("committed target %s did not receive its event", delivery.AgentID)
				}
				if operation.name == "playlist" {
					state, err := s.store.DesiredState(context.Background(), testTenant, delivery.AgentID)
					if err != nil || len(state.State.Content.URLs) != 1 || state.State.Content.URLs[0] != "https://display.example/page" {
						t.Fatalf("target %s lost committed playlist: %+v error=%v", delivery.AgentID, state, err)
					}
				} else if delivery.Status != "uncertain" {
					t.Fatalf("target %s attempt outcome=%s", delivery.AgentID, delivery.Status)
				}
			}
		})
	}
}

// TestProvisioningDatabaseOpenPreservesLiveDeliveries distinguishes maintenance
// access from a controller process restart while another controller is running.
func TestProvisioningDatabaseOpenPreservesLiveDeliveries(t *testing.T) {
	controller := testServerWithAgents(t, Config{}, "display")
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := controller.store.CreateCommand(ctx, testTenant, "live-event", "test", []string{"display"}, instruction.NewCommand(instruction.RebootCommand{}), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	maintenance := newServer(controller.config, "provisioning")
	if err := maintenance.openDatabase(ctx, testDatabaseKey, true); err != nil {
		t.Fatal(err)
	}
	defer maintenance.store.Close()
	event, err := controller.store.Event(ctx, testTenant, "live-event")
	if err != nil || len(event.Deliveries) != 1 || event.Deliveries[0].Status != "queued" {
		t.Fatalf("maintenance open changed live delivery: %+v, %v", event.Deliveries, err)
	}
	if claimed, err := controller.store.ClaimDelivery(ctx, testTenant, "live-event", "display", now); err != nil || !claimed {
		t.Fatalf("live delivery no longer claimable: %v", err)
	}
}

// TestOfflineAPIOutcomes distinguishes a single conflict from broadcast per-target rejection.
func TestOfflineAPIOutcomes(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "online", "offline")
	delete(s.sessions, "offline")
	handler, token := testAPI(t, s)
	sent := 0
	s.sendOverride = func(id string, _ protocol.Frame) error {
		if id != "online" {
			t.Error("offline target transmitted")
		}
		sent++
		return nil
	}
	request := httptest.NewRequest(http.MethodPost, testBase+"/agents/offline/reboot", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"agent_offline"`) {
		t.Fatalf("offline response %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, testBase+"/agents/offline/banner",
		strings.NewReader(`{"message":"Maintenance","severity":"info","duration_seconds":30}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"agent_offline"`) {
		t.Fatalf("offline banner response %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, testBase+"/agents/broadcast/playlist/reload", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("broadcast status %d", response.Code)
	}
	var accepted struct {
		EventID string `json:"event_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &accepted); err != nil {
		t.Fatal(err)
	}
	s.dispatch.workers.Wait()
	event, err := s.store.Event(context.Background(), testTenant, accepted.EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(event.Deliveries) != 2 || event.Deliveries[0].AgentID != "offline" || event.Deliveries[0].Status != "rejected" || event.Deliveries[1].Status != "uncertain" || sent != 1 {
		t.Fatalf("broadcast outcomes %+v sends=%d", event.Deliveries, sent)
	}
}

// TestDeliveryIsConsumedBeforeWrite checks the actual external-side-effect seam.
func TestDeliveryIsConsumedBeforeWrite(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "display")
	ctx := context.Background()
	now := time.Now().UTC()
	records, err := s.store.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.RebootCommand{}), now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.sendOverride = func(_ string, _ protocol.Frame) error {
		calls++
		event, err := s.store.Event(ctx, testTenant, "event")
		if err != nil || event.Deliveries[0].Status != "uncertain" {
			t.Errorf("write outcome: %#v %v", event, err)
		}
		return errors.New("ambiguous write")
	}
	s.deliverToSession(records[0], s.sessionFor(records[0].AgentID))
	s.deliverToSession(records[0], s.sessionFor(records[0].AgentID))

	if calls != 1 {
		t.Fatalf("attempts: %d", calls)
	}
}

// TestOfflineHardwareIsNeverReplayed retains its rejection across reconnect.
func TestOfflineHardwareIsNeverReplayed(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "display")
	session := s.sessions["display"]
	delete(s.sessions, "display")
	ctx := context.Background()
	now := time.Now().UTC()
	records, err := s.store.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, instruction.NewCommand(instruction.SerialCommand{Command: instruction.SerialStatus}), now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	s.deliverToSession(records[0], s.sessionFor(records[0].AgentID))
	s.sessions["display"] = session
	s.sendOverride = func(string, protocol.Frame) error { t.Error("offline hardware replayed"); return nil }
	s.deliverToSession(records[0], session)
	event, err := s.store.Event(ctx, testTenant, "event")
	if err != nil || event.Deliveries[0].Status != "rejected" {
		t.Fatalf("rejection %#v %v", event, err)
	}
}

// TestPublicationUsesNewestCommittedState prevents stale concurrent handlers from winning.
func TestPublicationUsesNewestCommittedState(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "display")
	ctx := context.Background()
	now := time.Now().UTC()
	first := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://one.example"}}
	old, err := s.store.UpdateDesiredStates(ctx, testTenant, "old", "test", []string{"display"}, store.DesiredChange{Content: &first}, now)
	if err != nil {
		t.Fatal(err)
	}
	next := instruction.ContentState{Mode: instruction.ContentPlaylist, URLs: []string{"https://two.example"}}
	latest, err := s.store.UpdateDesiredStates(ctx, testTenant, "new", "test", []string{"display"}, store.DesiredChange{Content: &next}, now)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.sendOverride = func(_ string, f protocol.Frame) error {
		calls++
		var state protocol.DesiredState
		if err := protocol.Decode(f.Payload, &state); err != nil {
			t.Error(err)
		}
		if state.Revision != latest[0].Revision || state.State.Content.URLs[0] != next.URLs[0] {
			t.Fatalf("stale publication %#v", state)
		}
		return nil
	}
	if err := s.publishDesiredState(old[0], "old"); err != nil {
		t.Fatal(err)
	}
	if err := s.publishDesiredState(latest[0], "new"); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("missing event publications %d", calls)
	}
}

// A stalled socket must not withhold the event ID or block every other display.
func TestDispatchReturnsBeforeSlowPeersAndOrdersEachDisplay(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "a", "b", "c", "healthy")
	handler, token := testAPI(t, s)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	healthy := make(chan string, 2)
	var slow atomic.Int32
	s.sendOverride = func(id string, frame protocol.Frame) error {
		var command protocol.Command
		if err := protocol.Decode(frame.Payload, &command); err != nil {
			return err
		}
		if id == "healthy" {
			healthy <- command.EventID
		} else {
			slow.Add(1)
			<-release
		}
		return nil
	}
	submit := func(target string) string {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, testBase+"/agents/"+target+"/playlist/reload", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { defer close(done); handler.ServeHTTP(response, request) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			unblock()
			<-done
			t.Fatal("HTTP acknowledgment waited for a stalled socket")
		}
		var ack struct {
			ID string `json:"event_id"`
		}
		if response.Code != 202 || json.Unmarshal(response.Body.Bytes(), &ack) != nil || ack.ID == "" {
			t.Fatalf("missing acknowledgment: %d %s", response.Code, response.Body)
		}
		return ack.ID
	}
	first := submit("broadcast")
	second := submit("healthy")
	for _, want := range []string{first, second} {
		select {
		case id := <-healthy:
			if id != want {
				t.Fatalf("got event %q before %q", id, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("healthy display stalled")
		}
	}
	unblock()
	s.dispatch.workers.Wait()
	if slow.Load() != 3 || s.dispatch.pending != 0 || len(s.dispatch.queues) != 0 || s.dispatch.active != 0 {
		t.Fatal("dispatcher failed to drain")
	}
}

// Closing admission and queue saturation must fail before a transaction starts.
func TestDispatchAdmissionRejectsBeforeCommit(t *testing.T) {
	s := newServer(Config{}, "test")
	run := func() error { t.Fatal("committed a command without capacity"); return nil }
	s.dispatch.pending = maxDispatchTargets
	if err := s.admit("screen", run); !errors.Is(err, errDispatchBusy) {
		t.Fatal(err)
	}
	s.dispatch.pending = maxDispatchTargets - 1
	if err := s.admit(broadcastTarget, run); !errors.Is(err, errDispatchBusy) {
		t.Fatal(err)
	}
	s.stopHTTPAdmission()
	if err := s.admit("screen", run); !errors.Is(err, errDispatchBusy) {
		t.Fatal(err)
	}
}

func TestShutdownLeavesUnclaimedWorkForRecovery(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "display")
	ctx, now := t.Context(), time.Now()
	command := instruction.NewCommand(instruction.SerialCommand{Command: instruction.SerialStatus})
	records, err := s.store.CreateCommand(ctx, testTenant, "event", "test", []string{"display"}, command, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	s.stopHTTPAdmission()
	s.deliverToSession(records[0], s.sessions["display"])
	event, err := s.store.Event(ctx, testTenant, "event")
	if err != nil || event.Deliveries[0].Status != "queued" {
		t.Fatalf("shutdown changed delivery: %#v %v", event, err)
	}
	if err := s.store.RecoverDeliveries(ctx); err != nil {
		t.Fatal(err)
	}
	event, err = s.store.Event(ctx, testTenant, "event")
	if err != nil || event.Deliveries[0].Status != "rejected" {
		t.Fatalf("recovery failed: %#v %v", event, err)
	}
}

// A reconnect invalidates only the stale captured session, never commands issued to its replacement.
func TestReplacedSessionCannotInheritQueuedWork(t *testing.T) {
	s := testServerWithAgents(t, Config{}, "display")
	old := s.sessions["display"]
	ctx, now := t.Context(), time.Now()
	queue := func(id string) store.PendingCommand {
		records, err := s.store.CreateCommand(ctx, testTenant, id, "test", []string{"display"}, instruction.NewCommand(instruction.ReloadCommand{}), now, now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return records[0]
	}
	stale := queue("old")
	fresh := &agentSession{tenantID: testTenant, id: "replacement", keys: old.keys, credential: old.credential}
	s.sessions["display"] = fresh
	current := queue("new")
	var sent []string
	s.sendOverride = func(_ string, frame protocol.Frame) error {
		var command protocol.Command
		if err := protocol.Decode(frame.Payload, &command); err != nil {
			return err
		}
		sent = append(sent, command.EventID)
		return nil
	}
	s.deliverToSession(stale, old)
	s.deliverToSession(current, fresh)
	event, err := s.store.Event(ctx, testTenant, "old")
	if err != nil || event.Deliveries[0].Status != "rejected" || len(sent) != 1 || sent[0] != "new" {
		t.Fatalf("stale result=%#v writes=%v error=%v", event.Deliveries, sent, err)
	}
}
