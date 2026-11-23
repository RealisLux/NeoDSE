// File purpose: Verifies one-way traffic, byte accounting and expiry of idle relays.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package relay

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// TestCopyKeepsOneWayStreamsOpen verifies that data in either direction
// keeps a relay connection open, as for long downloads or server-sent events,
// and that the connection closes once neither direction is active.
func TestCopyKeepsOneWayStreamsOpen(t *testing.T) {
	const idle = 500 * time.Millisecond
	clientApplication, clientSide := net.Pipe()
	upstreamSide, upstreamApplication := net.Pipe()
	defer clientApplication.Close()
	defer upstreamApplication.Close()
	result := make(chan [2]Transfer, 1)
	go func() { result <- Copy(clientSide, upstreamSide, idle) }()
	received := make(chan int64, 1)
	go func() {
		count, _ := io.Copy(io.Discard, clientApplication)
		received <- count
	}()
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
