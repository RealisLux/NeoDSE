// File purpose: Exposes authenticated, request-owned read-only dashboard image streams.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image/jpeg"
	"net/http"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

const (
	displayChunkBytes            = wire.MaxDisplayChunkBytes
	displayAuthorizationInterval = 5 * time.Second
)

type displayRelay struct {
	viewerID string
	agentID  string
	streamID string
	session  *agentSession
	control  chan protocol.Display
	frames   chan []byte
	cancel   context.CancelFunc
}

// newDisplayRelay allocates the control queue and the single pending frame slot.
func newDisplayRelay(agentID, streamID string, session *agentSession, cancel context.CancelFunc) *displayRelay {
	return &displayRelay{agentID: agentID, streamID: streamID, session: session,
		control: make(chan protocol.Display, 2), frames: make(chan []byte, 1), cancel: cancel}
}

// offerFrame keeps only the newest image the viewer has not written yet, so a
// viewer on a slower link skips intermediate frames instead of losing the
// stream. One ordered per-agent worker is the only producer for a relay.
func (relay *displayRelay) offerFrame(frame []byte) {
	for range 2 {
		select {
		case relay.frames <- frame:
			return
		default:
		}
		select {
		case <-relay.frames:
		default:
		}
	}
}

// displayStreamRoute owns capture and cleanup for one authenticated HTTP stream.
func (s *Server) displayStreamRoute(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		writeAPIError(w, http.StatusBadRequest, "display stream does not accept a request body")
		return
	}
	agentID := r.PathValue("agentId")
	session := s.sessionFor(agentID)
	if session == nil || session.tenantID != r.PathValue("tenantId") {
		writeAPIError(w, http.StatusConflict, "agent is offline")
		return
	}
	p, _ := principalFor(r)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	relay := newDisplayRelay(agentID, identity.RandomHex(16), session, cancel)
	relay.viewerID = p.AccountID
	authorized := func() bool {
		return s.streamAuthorized(ctx, p.authority, agentID, session, capView)
	}
	if !authorized() {
		writeAPIError(w, http.StatusForbidden, "display access revoked")
		return
	}
	if !s.installDisplayRelay(relay) {
		if current := session.display.Load(); current != nil {
			writeAPIError(w, http.StatusConflict, "Live preview is in use by account "+current.viewerID)
		} else {
			writeAPIError(w, http.StatusConflict, "agent display session changed")
		}
		return
	}
	// Close capture before admitting a replacement on the same session.
	defer session.display.CompareAndSwap(relay, nil)
	defer func() { _ = s.sendDisplayFrame(relay, "close") }()
	for _, step := range []struct {
		action, reply string
	}{{"prepare", "ready"}, {"open", "open"}} {
		if err := s.sendDisplayFrame(relay, step.action); err != nil {
			writeAPIError(w, http.StatusConflict, "agent display session changed")
			return
		}
		select {
		case message := <-relay.control:
			if message.Action != step.reply {
				writeAPIError(w, http.StatusServiceUnavailable, "agent could not start read-only display capture")
				return
			}
		case <-session.done:
			writeAPIError(w, http.StatusServiceUnavailable, "agent display relay closed")
			return
		case <-time.After(15 * time.Second):
			writeAPIError(w, http.StatusGatewayTimeout, "display capture startup timed out")
			return
		case <-ctx.Done():
			if r.Context().Err() == nil {
				writeAPIError(w, http.StatusServiceUnavailable, "agent display relay closed")
			}
			return
		}
	}
	if !authorized() {
		writeAPIError(w, http.StatusForbidden, "display access revoked")
		return
	}
	// Idle desktops may stay silent beyond the server's ordinary write timeout.
	response := s.startStream(w, r, "application/octet-stream", time.Time{})
	if response == nil {
		return
	}
	authorizationTicker := time.NewTicker(displayAuthorizationInterval)
	defer authorizationTicker.Stop()
	for {
		select {
		case frame := <-relay.frames:
			size := len(frame)
			if size == 0 || size > displayChunkBytes {
				return
			}
			if err := response.SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil {
				return
			}
			var length [4]byte
			binary.BigEndian.PutUint32(length[:], uint32(size))
			if _, err := w.Write(length[:]); err != nil {
				return
			}
			if _, err := w.Write(frame); err != nil {
				return
			}
			if err := response.Flush(); err != nil {
				return
			}
			if err := response.SetWriteDeadline(time.Time{}); err != nil {
				return
			}
		case <-relay.control:
			// Capture closed or failed on the agent after the stream started.
			return
		case <-authorizationTicker.C:
			if !authorized() {
				return
			}
		case <-session.done:
			return
		case <-ctx.Done():
			return
		}
	}
}

// Install under the sessions lock so a late request cannot reopen a disconnected session.
func (s *Server) installDisplayRelay(relay *displayRelay) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessions[relay.agentID] == relay.session && relay.session.display.CompareAndSwap(nil, relay)
}

func (s *Server) sendDisplayFrame(relay *displayRelay, action string) error {
	session := relay.session
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	if s.sessionFor(relay.agentID) != session {
		return errors.New("agent session changed")
	}
	session.nextSend++
	message := protocol.Display{Protocol: protocol.Version, SessionID: session.id, Sequence: session.nextSend, AgentID: relay.agentID,
		StreamID: relay.streamID, Action: action, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
	var err error
	message.Signature, err = protocol.SignDisplay(message, session.keys[keyderivation.TransportDisplay])
	if err != nil {
		return err
	}
	return s.sendFrame(relay.agentID, session.connectionID, "display", message)
}

// handleDisplayFrame authenticates and dispatches one agent-to-browser display frame.
func (s *Server) handleDisplayFrame(agentID string, payload []byte) error {
	var message protocol.Display
	if protocol.Decode(payload, &message) != nil {
		return errors.New("malformed display message")
	}
	if message.Protocol != protocol.Version || message.AgentID != agentID ||
		len(message.StreamID) != 32 || len(message.Data) > displayChunkBytes || len(message.Error) > 256 {
		return errors.New("invalid display identity or field bounds")
	}
	if message.Action != "open" && message.Action != "data" && message.Action != "close" && message.Action != "error" && message.Action != "ready" {
		return errors.New("unsupported display action")
	}
	if (message.Action == "data") != (len(message.Data) > 0) || (message.Action != "error" && message.Error != "") {
		return errors.New("invalid display payload fields")
	}
	session := s.sessionFor(agentID)
	if session == nil {
		return errors.New("agent session unavailable")
	}
	session.receiveMu.Lock()
	defer session.receiveMu.Unlock()
	if err := session.checkSequence("display", message.SessionID, message.Sequence); err != nil {
		return err
	}
	expected, err := protocol.SignDisplay(message, session.keys[keyderivation.TransportDisplay])
	if err := checkSignedTimestamp("display", message.Timestamp, err == nil && protocol.Verify(message.Signature, expected)); err != nil {
		return err
	}
	if message.Action == "data" {
		// Inspect only the JPEG header before the browser can allocate its decoded image.
		geometry, err := jpeg.DecodeConfig(bytes.NewReader(message.Data))
		if err != nil || geometry.Width <= 0 || geometry.Height <= 0 || int64(geometry.Width)*int64(geometry.Height) > wire.MaxDisplayPixels {
			return errors.New("invalid JPEG header or dimensions")
		}
	}
	session.lastReceived = message.Sequence
	relay := session.display.Load()
	if relay == nil || relay.streamID != message.StreamID {
		return nil
	}
	if message.Action == "data" {
		relay.offerFrame(message.Data)
		return nil
	}
	select {
	case relay.control <- message:
	default:
		relay.cancel()
	}
	return nil
}
