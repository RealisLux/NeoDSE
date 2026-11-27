// File purpose: Verifies bounded transport reads isolate unauthenticated peers and tolerate bursts.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// TestPartialAgentFramesHaveGlobalReceiveBound holds incomplete JSON strings
// open, checks controller responsiveness, and proves closing a peer restores capacity.
func TestPartialAgentFramesHaveGlobalReceiveBound(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, 32)
	s := newService(key)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/controller", s.handleController)
	mux.HandleFunc("GET /v1/agents/{agentId}", s.handleAgent)
	server := httptest.NewServer(mux)
	defer server.Close()
	defer s.stopPeers()
	base := "ws" + strings.TrimPrefix(server.URL, "http")
	request := signedControllerRequest(key, time.Now().UTC().Format(time.RFC3339), strings.Repeat("ab", 32))
	controller, _, err := websocket.Dial(context.Background(), base+"/v1/controller", &websocket.DialOptions{HTTPHeader: request.Header})
	if err != nil {
		t.Fatal(err)
	}
	defer controller.CloseNow()
	waitForControllerRegistration(t, s)
	frames := make(chan routedFrame, 64)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			var frame routedFrame
			if wsjson.Read(context.Background(), controller, &frame) != nil {
				return
			}
			if frame.Type == "from_agent" && string(frame.Payload) == "hello" {
				if wsjson.Write(context.Background(), controller, routedFrame{Type: "to_agent", AgentID: frame.AgentID, ConnectionID: frame.ConnectionID, Payload: []byte("approved")}) != nil {
					return
				}
			} else {
				frames <- frame
			}
		}
	}()
	defer func() { _ = controller.CloseNow(); <-readerDone }()

	dialAgent := func(id string) *websocket.Conn {
		t.Helper()
		connection, _, err := websocket.Dial(context.Background(), base+"/v1/agents/"+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.CloseNow() })
		if err := wsjson.Write(context.Background(), connection, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		var reply []byte
		if err := wsjson.Read(context.Background(), connection, &reply); err != nil || string(reply) != "approved" {
			t.Fatalf("controller approval failed: %q %v", reply, err)
		}
		return connection
	}
	startPartialFrame := func(connection *websocket.Conn) error {
		t.Helper()
		writer, err := connection.Writer(context.Background(), websocket.MessageText)
		if err != nil {
			return err
		}
		// Exceed the WebSocket write buffer so an unfinished message reaches the
		// server. Keeping the JSON string open also keeps its decoder blocked.
		_, err = writer.Write(append([]byte{'"'}, bytes.Repeat([]byte{'a'}, 64<<10)...))
		return err
	}
	clients := make([]*websocket.Conn, maxConcurrentAgentFrames)
	for index := range clients {
		clients[index] = dialAgent(fmt.Sprintf("partial-%02d", index))
		if err := startPartialFrame(clients[index]); err != nil {
			t.Fatal(err)
		}
		waitForAgentFrameCount(t, s, index+1)
	}
	limited := dialAgent("over-capacity")
	_ = startPartialFrame(limited)
	readCtx, cancelRead := context.WithTimeout(t.Context(), agentFrameAdmissionWait+time.Second)
	defer cancelRead()
	if _, _, err := limited.Read(readCtx); err == nil {
		t.Fatal("over-capacity partial frame remained connected")
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("over-capacity partial frame was not rejected promptly")
	}
	if got := len(s.frameSlots); got != maxConcurrentAgentFrames {
		t.Fatalf("active receive frames = %d, want %d", got, maxConcurrentAgentFrames)
	}
	pingCtx, cancelPing := context.WithTimeout(t.Context(), time.Second)
	defer cancelPing()
	if err := controller.Ping(pingCtx); err != nil {
		t.Fatalf("agent receive saturation blocked the authenticated controller: %v", err)
	}
	_ = clients[0].CloseNow()
	waitForAgentFrameCount(t, s, maxConcurrentAgentFrames-1)
	recovered := dialAgent("recovered")
	if err := wsjson.Write(context.Background(), recovered, []byte("probe")); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case frame := <-frames:
			if frame.Type == "from_agent" && frame.AgentID == "recovered" && string(frame.Payload) == "probe" {
				s.stopPeers()
				if len(s.frameSlots) != 0 || s.queueBudget.Load() != 0 {
					t.Fatal("shutdown leaked receive or queued-frame reservations")
				}
				return
			}
		case <-deadline:
			t.Fatal("closing an incomplete frame did not restore receive capacity")
		}
	}
}

// TestAgentFrameBurstSurvivesAdmissionDelay keeps the receive bound while a
// complete-frame burst waits through a short period of busy routing workers.
func TestAgentFrameBurstSurvivesAdmissionDelay(t *testing.T) {
	const pendingFrames = 99
	s := newService(nil)
	held := make(chan struct{}, maxConcurrentAgentFrames)
	started := make(chan struct{}, pendingFrames)
	completed := make(chan bool, pendingFrames)
	forwarded := make(chan []byte, pendingFrames)
	release := make(chan struct{})
	pendingStart := make(chan struct{})
	var releaseOnce sync.Once
	var pendingStartOnce sync.Once
	releaseHolders := func() { releaseOnce.Do(func() { close(release) }) }
	startPending := func() { pendingStartOnce.Do(func() { close(pendingStart) }) }

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer connection.CloseNow()
		connection.SetReadLimit(maxMessageBytes)
		if r.URL.Path == "/pending" {
			started <- struct{}{}
			<-pendingStart
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		accepted := s.readFrame(ctx, connection, s.frameSlots, func(payload []byte) bool {
			if r.URL.Path == "/holder" {
				held <- struct{}{}
				<-release
			} else {
				forwarded <- payload
			}
			return true
		})
		if r.URL.Path == "/pending" {
			completed <- accepted
		}
	}))
	defer server.Close()
	defer releaseHolders()
	defer startPending()
	base := "ws" + strings.TrimPrefix(server.URL, "http")
	dialFrame := func(path string) {
		t.Helper()
		connection, _, err := websocket.Dial(context.Background(), base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = connection.CloseNow() })
		if err := wsjson.Write(context.Background(), connection, []byte("probe")); err != nil {
			t.Fatal(err)
		}
	}
	for range maxConcurrentAgentFrames {
		dialFrame("/holder")
		select {
		case <-held:
		case <-time.After(2 * time.Second):
			t.Fatal("frame did not enter its blocked routing callback")
		}
	}
	for range pendingFrames {
		dialFrame("/pending")
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("pending frame reader did not start")
		}
	}
	// Start admission only after every reader has started and every complete
	// frame has been written, excluding connection setup from the wait budget.
	// The former 100 ms admission policy disconnected healthy queued frames
	// during this bounded routing delay.
	startPending()
	select {
	case <-completed:
		t.Fatal("queued frame ended before routing capacity was released")
	case <-time.After(250 * time.Millisecond):
	}
	if got := len(s.frameSlots); got != maxConcurrentAgentFrames {
		t.Fatalf("waiting frames changed the receive bound: %d", got)
	}
	releaseHolders()
	deadline := time.After(3 * time.Second)
	for range pendingFrames {
		select {
		case accepted := <-completed:
			if !accepted {
				t.Fatal("healthy frame rejected after routing capacity became available")
			}
		case <-deadline:
			t.Fatal("queued frame did not complete after routing capacity was released")
		}
		select {
		case payload := <-forwarded:
			if string(payload) != "probe" {
				t.Fatalf("forwarded payload=%q", payload)
			}
		default:
			t.Fatal("accepted frame was not forwarded")
		}
	}
	waitForAgentFrameCount(t, s, 0)
}

// TestAgentFrameBurstWaitsForReceiveCapacity keeps the decoder allocation bound
// while allowing a complete frame to use capacity released by a short burst.
func TestAgentFrameBurstWaitsForReceiveCapacity(t *testing.T) {
	s := newService(nil)
	frames := make(chan []byte, 1)
	pendingDone := make(chan bool, 1)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer connection.CloseNow()
		connection.SetReadLimit(maxMessageBytes)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		accepted := s.readFrame(ctx, connection, s.frameSlots, func(payload []byte) bool {
			frames <- payload
			return true
		})
		if r.URL.Path == "/pending" {
			pendingDone <- accepted
		}
	}))
	defer server.Close()
	base := "ws" + strings.TrimPrefix(server.URL, "http")
	clients := make([]*websocket.Conn, maxConcurrentAgentFrames)
	for index := range clients {
		connection, _, err := websocket.Dial(context.Background(), base, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.CloseNow()
		clients[index] = connection
		writer, err := connection.Writer(context.Background(), websocket.MessageText)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(append([]byte{'"'}, bytes.Repeat([]byte{'a'}, 64<<10)...)); err != nil {
			t.Fatal(err)
		}
		waitForAgentFrameCount(t, s, index+1)
	}
	pending, _, err := websocket.Dial(context.Background(), base+"/pending", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.CloseNow()
	if err := wsjson.Write(context.Background(), pending, []byte("probe")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pendingDone:
		t.Fatal("a short receive burst disconnected the waiting frame")
	case <-time.After(25 * time.Millisecond):
	}
	if got := len(s.frameSlots); got != maxConcurrentAgentFrames {
		t.Fatalf("waiting frame exceeded the decoder bound: %d", got)
	}
	_ = clients[0].CloseNow()
	select {
	case payload := <-frames:
		if string(payload) != "probe" {
			t.Fatalf("forwarded payload=%q", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting frame did not use released receive capacity")
	}
	if !<-pendingDone {
		t.Fatal("waiting frame was rejected after capacity became available")
	}
}

// TestFrameCapacityAtExpiry models a reader resuming after its admission timer
// fired while another reader released capacity. Available slots must win over
// expiry, while a full decoder pool still rejects without another wait.
func TestFrameCapacityAtExpiry(t *testing.T) {
	for _, full := range []bool{false, true} {
		name := "available"
		if full {
			name = "full"
		}
		t.Run(name, func(t *testing.T) {
			for attempt := range 64 {
				slots := make(chan struct{}, maxConcurrentAgentFrames)
				occupied := maxConcurrentAgentFrames - 1
				if full {
					occupied++
				}
				for range occupied {
					slots <- struct{}{}
				}
				expired := make(chan time.Time, 1)
				expired <- time.Time{}
				if accepted := waitForFrameCapacity(slots, expired); accepted == full {
					t.Fatalf("attempt=%d accepted=%t full=%t", attempt, accepted, full)
				}
				if len(slots) != maxConcurrentAgentFrames {
					t.Fatalf("reserved slots=%d, want %d", len(slots), maxConcurrentAgentFrames)
				}
			}
		})
	}
}

// waitForAgentFrameCount synchronizes partial-frame fixtures without allocation-heavy payloads.
func waitForAgentFrameCount(t *testing.T, s *service, wanted int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(s.frameSlots) == wanted {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("active receive frames = %d, want %d", len(s.frameSlots), wanted)
}
