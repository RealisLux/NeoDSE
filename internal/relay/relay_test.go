// File purpose: Verifies one-way traffic, byte accounting and expiry of idle relays.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package relay

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// TestCopyKeepsOneWayStreamsOpen verifies that data in either direction
// keeps a relay connection open, as for long downloads or server-sent events,
// and that the connection closes once neither direction is active.
func TestCopyKeepsOneWayStreamsOpen(t *testing.T) {
	const idle = 500 * time.Millisecond
	received := make(chan int64, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer ws.CloseNow()
		count, _ := io.Copy(io.Discard, websocket.NetConn(r.Context(), ws, websocket.MessageBinary))
		received <- count
	}))
	defer server.Close()
	ws, _, err := websocket.Dial(t.Context(), server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	clientSide := websocket.NetConn(t.Context(), ws, websocket.MessageBinary)
	upstreamSide, upstreamApplication := net.Pipe()
	defer upstreamApplication.Close()
	result := make(chan [2]Transfer, 1)
	go func() { result <- Copy(clientSide, upstreamSide, idle) }()
	var sent int64
	for started := time.Now(); time.Since(started) < 3*idle; sent++ {
		if _, err := upstreamApplication.Write([]byte{'x'}); err != nil {
			t.Fatalf("one-way stream closed after %d bytes while data was flowing: %v", sent, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case transfers := <-result:
		err := transfers[0].Err
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("idle relay ended with %v, want an expected idle timeout", err)
		}
		for _, transfer := range transfers {
			if transfer.Direction == "upstream_to_client" && transfer.Bytes != sent ||
				transfer.Direction == "client_to_upstream" && transfer.Bytes != 0 {
				t.Fatalf("unexpected byte count for %s: %d", transfer.Direction, transfer.Bytes)
			}
		}
	case <-time.After(idle + 5*time.Second):
		t.Fatal("relay stayed open after both directions were idle")
	}
	if count := <-received; count != sent {
		t.Fatalf("client received %d of %d streamed bytes", count, sent)
	}
}
