// File purpose: Verifies one-use, expiring, stream-scoped VNC credentials.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVNCCredentialLifecycle(t *testing.T) {
	a := &Agent{}
	if _, err := a.prepareVNCCredential("stream"); err == nil {
		t.Fatal("credential issued without PAM authority")
	}
	a.vncAuthReady = true
	old, err := a.prepareVNCCredential("old")
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.prepareVNCCredential("stream")
	if err != nil || a.consumeVNCCredential(token) {
		t.Fatal("credential requires an open viewer", err)
	}
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	a.display.conn = local
	if _, err := a.prepareVNCCredential("other"); err == nil {
		t.Fatal("prepared another viewer during capture")
	}
	a.closeDisplayStream("old", nil)
	a.closeDisplayStream("stream", remote)
	if a.consumeVNCCredential(old) || !a.consumeVNCCredential(token) || a.consumeVNCCredential(token) {
		t.Fatal("credential must belong to the current stream and work exactly once")
	}
	a.closeDisplayStream("stream", local)
	if a.display != (displayStream{}) {
		t.Fatal("stream retained after close")
	}
}

func TestVNCCredentialExpiryAndRevocation(t *testing.T) {
	for _, reason := range []string{"expiry", "revocation", "disconnect"} {
		t.Run(reason, func(t *testing.T) {
			a := &Agent{vncAuthReady: true}
			token, err := a.prepareVNCCredential("stream")
			if err != nil {
				t.Fatal(err)
			}
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			a.display.conn = local
			switch reason {
			case "expiry":
				a.display.expires = time.Now().Add(-time.Second)
			case "revocation":
				a.closeDisplayStream("stream", nil)
			case "disconnect":
				a.clearSession()
			}
			if a.consumeVNCCredential(token) {
				t.Fatal("invalid token accepted")
			}
		})
	}
}

// TestVNCAuthRejectsOversizedUnterminatedToken bounds reads before a peer sends EOF.
func TestVNCAuthRejectsOversizedUnterminatedToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	connection, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	agent := &Agent{}
	done := make(chan struct{})
	go func() { agent.handleVNCAuthConnection(connection, uint32(os.Getuid())); close(done) }()
	if _, err := client.Write([]byte(strings.Repeat("a", vncTokenMaxBytes+2))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		client.Close()
		<-done
		t.Fatal("oversized input waited for EOF or the connection timeout")
	}
}

// TestVNCAuthConnectionRejectsWrongUIDAndConsumesCredential exercises kernel peer credentials and replay rejection.
func TestVNCAuthConnectionRejectsWrongUIDAndConsumesCredential(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	a := &Agent{vncAuthReady: true}
	token, err := a.prepareVNCCredential("stream")
	if err != nil {
		t.Fatal(err)
	}
	a.display.conn = local
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "auth.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, test := range []struct {
		name     string
		uid      uint32
		want     byte
		rejected bool
	}{
		{"wrong uid", uint32(os.Getuid() + 1), 0, true},
		{"allowed uid", uint32(os.Getuid()), 1, false},
		{"replay", uint32(os.Getuid()), 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := net.Dial("unix", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { defer close(done); a.handleVNCAuthConnection(peer, test.uid) }()
			_, _ = client.Write([]byte(token + "\n"))
			var result [1]byte
			n, err := client.Read(result[:])
			if test.rejected {
				if n != 0 || err == nil {
					t.Fatal("wrong UID received an authentication response")
				}
			} else if err != nil || n != 1 || result[0] != test.want {
				t.Fatalf("response=%v n=%d err=%v", result, n, err)
			}
			<-done
		})
	}
}
