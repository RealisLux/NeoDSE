// File purpose: Verifies control-channel deadlines and decode ownership on real WebSockets.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package wsconn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
)

// pipeUpgrade completes the library's normal handshake over a synchronous
// pipe. Tests can hold a write in flight and advance the virtual clock.
type pipeUpgrade struct {
	*httptest.ResponseRecorder
	clientSocket, serverSocket net.Conn
	server                     *websocket.Conn
}

func (p *pipeUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return p.serverSocket, bufio.NewReadWriter(bufio.NewReader(p.serverSocket), bufio.NewWriter(p.serverSocket)), nil
}

func (p *pipeUpgrade) RoundTrip(r *http.Request) (*http.Response, error) {
	server, err := websocket.Accept(p, r, nil)
	if err != nil {
		return nil, err
	}
	p.server = server
	response := p.Result()
	response.Body = p.clientSocket
	return response, nil
}

func socketPair(t *testing.T) (client, server *websocket.Conn) {
	t.Helper()
	p := &pipeUpgrade{ResponseRecorder: httptest.NewRecorder()}
	p.clientSocket, p.serverSocket = net.Pipe()
	t.Cleanup(func() { _ = p.clientSocket.Close(); _ = p.serverSocket.Close() })
	client, _, err := websocket.Dial(t.Context(), "ws://transport.test", &websocket.DialOptions{HTTPClient: &http.Client{Transport: p}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.CloseNow(); _ = p.server.CloseNow() })
	return client, p.server
}

func TestPingDuringDataWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := socketPair(t)
		client.CloseRead(t.Context())
		written := make(chan error, 1)
		go func() { written <- client.Write(t.Context(), websocket.MessageText, []byte("display")) }()
		synctest.Wait()
		ping := make(chan error, 1)
		go func() { ping <- Ping(t.Context(), client, 10*time.Second) }()
		time.Sleep(6 * time.Second)
		if _, data, err := server.Read(t.Context()); err != nil || string(data) != "display" {
			t.Fatalf("data write delivered %q: %v", data, err)
		}
		server.CloseRead(t.Context())
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		if err := <-ping; err != nil {
			t.Fatalf("keepalive interrupted by a healthy data write: %v", err)
		}
	})
}

func TestPingKeepsOverallDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _ := socketPair(t)
		go func() { _ = client.Write(t.Context(), websocket.MessageText, []byte("display")) }()
		synctest.Wait()
		start := time.Now()
		if err := Ping(t.Context(), client, 8*time.Second); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("keepalive timeout: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 8*time.Second {
			t.Fatalf("keepalive expired after %s", elapsed)
		}
	})
}

func TestPongDuringLargeMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := socketPair(t)
		client.CloseRead(t.Context())
		payload := bytes.Repeat([]byte("display "), 32<<10)
		expected, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		expected = append(expected, '\n')
		server.SetReadLimit(int64(len(expected)))
		written := make(chan error, 1)
		go func() { written <- WriteJSON(t.Context(), client, payload) }()
		_, msg, err := server.Reader(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		received := make(chan []byte, 1)
		go func() {
			var data bytes.Buffer
			for {
				time.Sleep(time.Second)
				if _, err := io.CopyN(&data, msg, 32<<10); err != nil {
					break
				}
			}
			received <- data.Bytes()
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := server.Ping(ctx); err != nil {
			t.Fatalf("automatic pong delayed by application data: %v", err)
		}
		if data := <-received; !bytes.Equal(data, expected) {
			t.Fatalf("JSON message differs from the expected encoding: got %d bytes, want %d", len(data), len(expected))
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	})
}

func TestReadJSONReturnsDecodeErrorToCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := socketPair(t)
		go func() { _ = server.Write(t.Context(), websocket.MessageText, []byte("123")) }()
		var value string
		var typeError *json.UnmarshalTypeError
		var reader JSONReader
		start := time.Now()
		if err := reader.Read(t.Context(), client, &value); !errors.As(err, &typeError) {
			t.Fatalf("decode error: %v", err)
		}
		if time.Since(start) != 0 {
			t.Fatal("decoding a complete message waited for a close handshake")
		}
	})
}
