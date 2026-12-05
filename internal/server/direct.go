// File purpose: Accepts only device enrollment, control and bounded content streams on the agent listener.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/relay"
	"github.com/RealisLux/NeoDSE/internal/wire"
	"github.com/RealisLux/NeoDSE/internal/wsconn"
	"github.com/coder/websocket"
)

type directPeer struct {
	id string
	ws *websocket.Conn
}

type controllerLink struct {
	mu       sync.RWMutex
	peers    map[string]*directPeer
	pending  chan struct{}
	decoding chan struct{}
	content  int
	streams  map[string]int
}

func newDirectLink() *controllerLink {
	return &controllerLink{peers: make(map[string]*directPeer), streams: make(map[string]int), pending: make(chan struct{}, 32), decoding: make(chan struct{}, 16)}
}

func (l *controllerLink) peer(id, conn string) *directPeer {
	l.mu.RLock()
	defer l.mu.RUnlock()
	p := l.peers[id]
	if p != nil && p.id == conn {
		return p
	}
	return nil
}

func (l *controllerLink) currentRoute(id, conn string) bool { return l.peer(id, conn) != nil }

func (l *controllerLink) send(id, conn string, frame protocol.Frame) error {
	p := l.peer(id, conn)
	if p == nil {
		return errAgentOffline
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return wsconn.WriteJSON(ctx, p.ws, frame)
}

func (l *controllerLink) disconnect(id, conn string) error {
	if p := l.peer(id, conn); p != nil {
		return p.ws.CloseNow()
	}
	return nil
}

func (s *Server) agentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v2/enroll/{id}", s.enrollDevice)
	mux.HandleFunc("GET /v2/control/{id}", s.controlDevice)
	mux.HandleFunc("GET /v2/content/{id}", s.contentStream)
	return mux
}

// The TLS handshake proves possession. Enrollment or the SQLite key binding authorizes that key.
func deviceKey(r *http.Request) (string, bool) {
	if !identity.ValidAgentID(r.PathValue("id")) || r.TLS == nil || len(r.TLS.PeerCertificates) != 1 {
		return "", false
	}
	leaf := r.TLS.PeerCertificates[0]
	k, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() || leaf.IsCA {
		return "", false
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return device.Fingerprint(leaf.RawSubjectPublicKeyInfo), err == nil
}

func (s *Server) allowedDevice(r *http.Request) (string, bool) {
	key, ok := deviceKey(r)
	if !ok {
		return "", false
	}
	ctx, cancel := context.WithTimeout(r.Context(), storeOperationTimeout)
	defer cancel()
	stored, err := s.store.AgentKey(ctx, r.PathValue("id"))
	return key, err == nil && stored == key
}

func (s *Server) enrollDevice(w http.ResponseWriter, r *http.Request) {
	key, ok := deviceKey(r)
	if !ok {
		http.Error(w, "invalid device identity", http.StatusForbidden)
		return
	}
	select {
	case s.link.pending <- struct{}{}:
		defer func() { <-s.link.pending }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(256)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	kind, token, err := ws.Read(ctx)
	if err != nil || kind != websocket.MessageText || len(token) != 64 {
		return
	}
	id := r.PathValue("id")
	err = s.store.Redeem(ctx, id, string(token), key, time.Now())
	clear(token)
	if err != nil {
		_ = ws.Write(ctx, websocket.MessageText, []byte("rejected"))
		return
	}
	// Validate again before evicting so a reconnect using the replacement key survives.
	s.authenticatedSession(ctx, id)
	_ = ws.Write(ctx, websocket.MessageText, []byte("enrolled"))
}

func (s *Server) controlDevice(w http.ResponseWriter, r *http.Request) {
	fingerprint, ok := s.allowedDevice(r)
	if !ok {
		http.Error(w, "device unauthorized", http.StatusForbidden)
		return
	}
	secret, err := device.ChannelKey(r.TLS)
	if err != nil {
		http.Error(w, "TLS channel unavailable", http.StatusForbidden)
		return
	}
	defer clear(secret)
	id := r.PathValue("id")
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	p := &directPeer{id: identity.RandomHex(16), ws: ws}
	link := s.link
	link.mu.Lock()
	if link.peers[id] != nil || len(link.peers) >= wire.MaxConnectedAgents {
		link.mu.Unlock()
		return
	}
	link.peers[id] = p
	link.mu.Unlock()
	defer func() {
		s.clearRouteSession(id, p.id)
		link.mu.Lock()
		delete(link.peers, id)
		link.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = ws.CloseNow() })
	defer stop()
	helloCtx, endHello := context.WithTimeout(ctx, 10*time.Second)
	ws.SetReadLimit(2048)
	kind, raw, err := ws.Read(helloCtx)
	endHello()
	var frame protocol.Frame
	if err != nil || kind != websocket.MessageText || protocol.Decode(raw, &frame) != nil || frame.Type != "hello" {
		return
	}
	hk, err := keyderivation.Derive(secret, id, keyderivation.TransportHandshake)
	if err != nil || s.handleHello(id, p.id, frame.Payload, secret, hk, fingerprint) != nil {
		return
	}
	session := s.sessionFor(id)
	if session == nil {
		return
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-session.done:
				_ = ws.CloseNow()
				return
			case <-ticker.C:
				if time.Now().After(r.TLS.PeerCertificates[0].NotAfter) || s.authenticatedSession(ctx, id) != session {
					_ = ws.CloseNow()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-finished }()
	ws.SetReadLimit(wire.MaxFrameBytes)
	for {
		readCtx, endRead := context.WithTimeout(ctx, 60*time.Second)
		kind, reader, err := ws.Reader(readCtx)
		if err != nil || kind != websocket.MessageText {
			endRead()
			return
		}
		select {
		case link.decoding <- struct{}{}:
		case <-readCtx.Done():
			endRead()
			return
		}
		raw, err := io.ReadAll(reader)
		if err == nil {
			err = s.handleAgentFrame(id, p.id, raw)
		}
		<-link.decoding
		endRead()
		if err != nil {
			return
		}
	}
}

func (s *Server) handleAgentFrame(id, conn string, raw []byte) error {
	err := s.receiveDirect(id, raw)
	if err != nil {
		s.rejectAgentFrame(id, conn, err.Error())
	}
	return err
}

func (s *Server) receiveDirect(id string, raw []byte) error {
	var f protocol.Frame
	if err := protocol.Decode(raw, &f); err != nil {
		return errors.New("malformed control frame")
	}
	switch f.Type {
	case "status":
		if s.handleStatus(id, f.Payload) {
			return nil
		}
	case "receipt":
		if err := s.handleReceipt(id, f.Payload); err != nil {
			return fmt.Errorf("invalid authenticated receipt: %w", err)
		}
		return nil
	case "display":
		if err := s.handleDisplayFrame(id, f.Payload); err != nil {
			return fmt.Errorf("invalid authenticated display relay frame: %w", err)
		}
		return nil
	}
	return errors.New("invalid control frame")
}

func (s *Server) contentStream(w http.ResponseWriter, r *http.Request) {
	key, ok := s.allowedDevice(r)
	id := r.PathValue("id")
	if !ok {
		http.Error(w, "device unauthorized", http.StatusForbidden)
		return
	}
	session := s.authenticatedSession(r.Context(), id)
	if session == nil || session.credential != key || session.id != r.Header.Get("X-NeoDSE-Session") {
		http.Error(w, "control session required", http.StatusForbidden)
		return
	}
	l := s.link
	l.mu.Lock()
	limits := s.config.Server.ContentLimits
	if l.content >= limits.MaxConnections || l.streams[id] >= limits.MaxAgentConnections {
		l.mu.Unlock()
		http.Error(w, "stream limit reached", http.StatusTooManyRequests)
		return
	}
	l.content++
	l.streams[id]++
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.content--
		l.streams[id]--
		if l.streams[id] == 0 {
			delete(l.streams, id)
		}
		l.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		select {
		case <-session.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	d := net.Dialer{Timeout: 5 * time.Second}
	upstream, err := d.DialContext(ctx, "tcp4", s.config.Server.ContentProxy)
	if err != nil {
		// Upgrade only after reaching the proxy so the agent can distinguish
		// an unavailable proxy from a content stream that closed normally.
		http.Error(w, "content proxy unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	stream := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	ws.SetReadLimit(64 << 10)
	stop := context.AfterFunc(ctx, func() {
		_ = upstream.Close()
		_ = ws.CloseNow()
	})
	defer stop()
	relay.Copy(stream, upstream, relay.IdleTimeout)
}
