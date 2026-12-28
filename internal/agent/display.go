// File purpose: Streams read-only JPEG frames from Weston's local VNC backend.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

const (
	displayVNCAddress = "127.0.0.1:5900"
	displayChunkBytes = wire.MaxDisplayChunkBytes
)

// displayMu binds the prepared PAM credential to a single capture connection.
type displayStream struct {
	id, token string
	expires   time.Time
	conn      net.Conn
}

// handleDisplay dispatches one authenticated display-control frame from the controller.
func (a *Agent) handleDisplay(message protocol.Display) error {
	if !a.verifyDisplay(message) {
		return errors.New("display relay authentication failed")
	}
	switch message.Action {
	case "prepare":
		_, err := a.prepareVNCCredential(message.StreamID)
		if err != nil {
			return a.sendDisplay(message.StreamID, "error", nil, "could not prepare VNC authentication")
		}
		return a.sendDisplay(message.StreamID, "ready", nil, "")
	case "open":
		return a.openDisplayStream(message.StreamID)
	case "close":
		a.closeDisplayStream(message.StreamID, nil)
		return nil
	default:
		return errors.New("invalid display relay action")
	}
}

// verifyDisplay authenticates and advances the shared inbound transport sequence.
func (a *Agent) verifyDisplay(message protocol.Display) bool {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if !a.validInbound(message.Protocol, message.AgentID, message.SessionID, message.Sequence) || len(message.StreamID) != 32 ||
		len(message.Data) != 0 || message.Error != "" ||
		(message.Action != "prepare" && message.Action != "open" && message.Action != "close") {
		return false
	}
	expected, err := protocol.SignDisplay(message, a.session.keys[keyderivation.TransportDisplay])
	if err != nil || !protocol.Verify(message.Signature, expected) {
		return false
	}
	timestamp, err := time.Parse(time.RFC3339Nano, message.Timestamp)
	if err != nil || !replay.Fresh(timestamp, time.Now().UTC(), wire.MaxClockSkew) {
		return false
	}
	a.session.received = message.Sequence
	return true
}

// openDisplayStream connects the prepared stream to Weston's loopback VNC listener.
func (a *Agent) openDisplayStream(streamID string) error {
	a.displayMu.Lock()
	prepared := a.display
	a.displayMu.Unlock()
	if prepared.id != streamID || prepared.conn != nil || prepared.token == "" || !time.Now().Before(prepared.expires) {
		return a.sendDisplay(streamID, "error", nil, "VNC authentication credential expired")
	}
	configuration, err := loadVNCTLSConfig(vncCertificatePath)
	if err != nil {
		a.infof("! VNC TLS trust unavailable: %v", err)
		return a.sendDisplay(streamID, "error", nil, "local VNC TLS trust is unavailable")
	}
	connection, err := (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext(a.ctx, "tcp4", displayVNCAddress)
	if err != nil {
		return a.sendDisplay(streamID, "error", nil, "local VNC service is unavailable")
	}
	a.displayMu.Lock()
	if a.display != prepared || !time.Now().Before(prepared.expires) {
		a.displayMu.Unlock()
		_ = connection.Close()
		return a.sendDisplay(streamID, "error", nil, "VNC authentication credential expired")
	}
	a.display.conn = connection
	a.displayMu.Unlock()
	a.displayWorkers.Go(func() { a.captureDisplayStream(streamID, connection, prepared.token, configuration) })
	return nil
}

// captureDisplayStream authenticates RFB and forwards bounded JPEG frames until closure.
func (a *Agent) captureDisplayStream(streamID string, connection net.Conn, credential string, configuration *tls.Config) {
	viewer := newRFBViewer(connection, credential, configuration)
	if err := viewer.initialize(); err != nil {
		a.infof("! Read-only display initialization failed: %v", err)
		a.closeDisplayStream(streamID, connection)
		_ = a.sendDisplay(streamID, "error", nil, boundedDiagnostic(err.Error(), 120))
		return
	}
	a.infof("| Read-only display connected at %dx%d", viewer.width, viewer.height)
	if err := a.sendDisplay(streamID, "open", nil, ""); err != nil {
		a.closeDisplayStream(streamID, connection)
		return
	}
	for {
		frame, err := viewer.nextJPEG()
		if err == nil {
			err = a.sendDisplay(streamID, "data", frame, "")
		}
		if err != nil {
			a.infof("! Read-only display capture closed: %v", err)
			a.closeDisplayStream(streamID, connection)
			if errors.Is(err, net.ErrClosed) {
				_ = a.sendDisplay(streamID, "close", nil, "")
			} else {
				_ = a.sendDisplay(streamID, "error", nil, "local VNC capture closed")
			}
			return
		}
	}
}

// sendDisplay signs and sends one display frame in the agent session sequence.
func (a *Agent) sendDisplay(streamID, action string, data []byte, publicError string) error {
	previewID := ""
	if action == "data" {
		previewID = streamID
	}
	return a.submit(keyderivation.TransportDisplay, previewID, func(msg outbound) error {
		message := protocol.Display{Protocol: protocol.Version, SessionID: msg.session, Sequence: msg.sequence,
			AgentID: a.config.Agent.ID, StreamID: streamID, Action: action, Data: data, Error: publicError,
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano)}
		var err error
		message.Signature, err = protocol.SignDisplay(message, msg.key)
		if err != nil {
			return fmt.Errorf("sign display relay: %w", err)
		}
		return msg.send("display", message, msg.timeout)
	})
}

// An empty ID closes the whole session. A late worker must never close a
// replacement viewer, even if the controller reused the same stream ID.
func (a *Agent) closeDisplayStream(id string, expected net.Conn) {
	a.displayMu.Lock()
	d := a.display
	if (id != "" && d.id != id) || (expected != nil && d.conn != expected) {
		a.displayMu.Unlock()
		return
	}
	a.display = displayStream{}
	a.displayMu.Unlock()
	if d.conn != nil {
		_ = d.conn.Close()
	}
}
