// File purpose: Resolve the TLS device identity or display an expiring controller pairing code.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/wsconn"
	"github.com/coder/websocket"
)

func requestEnrollment(ctx context.Context, client *http.Client, cfg Config, version string) (protocol.PairingReply, error) {
	var reply protocol.PairingReply
	ctx, cancel := context.WithTimeout(ctx, transportDialTimeout)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.TrimRight(cfg.Transport.URL, "/")+"/v2/enroll", &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return reply, err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(2048)
	req := protocol.PairingRequest{Hostname: hostname(), Version: version, FriendlyName: cfg.Agent.FriendlyName}
	if err = wsconn.WriteJSON(ctx, ws, req); err != nil {
		return reply, err
	}
	kind, raw, err := ws.Read(ctx)
	if err != nil {
		return reply, err
	}
	if kind != websocket.MessageText || protocol.Decode(raw, &reply) != nil || !validEnrollment(reply) {
		return protocol.PairingReply{}, errors.New("invalid enrollment response")
	}
	return reply, nil
}

func validEnrollment(reply protocol.PairingReply) bool {
	if reply.Disabled {
		return reply == (protocol.PairingReply{Disabled: true})
	}
	if reply.AgentID != "" {
		return identity.ValidAgentID(reply.AgentID) && identity.ValidFriendlyName(reply.FriendlyName) && reply.Code == "" && reply.ExpiresAt == 0
	}
	if len(reply.Code) != 8 || reply.FriendlyName != "" || reply.ExpiresAt <= time.Now().Unix() {
		return false
	}
	for _, ch := range reply.Code {
		if !strings.ContainsRune(identity.PairingAlphabet, ch) {
			return false
		}
	}
	return true
}

// awaitEnrollment runs before starting proxy, command, capture and hardware
// workers. A lost response or a reboot requires only another proof of key ownership.
func (a *Agent) awaitEnrollment(ctx context.Context) bool {
	backoff := time.Second
	for ctx.Err() == nil {
		reply, err := requestEnrollment(ctx, a.client, a.config, a.version)
		if err == nil && reply.AgentID != "" {
			a.config.Agent.ID = reply.AgentID
			a.config.Agent.FriendlyName = reply.FriendlyName
			return true
		}
		switch {
		case err != nil:
			a.infof("! Enrollment status unavailable, retrying")
			backoff = min(2*backoff, transportRetryMax)
		case reply.Disabled:
			_ = a.sendUIStatus("pairing_disabled", "warning", "Display enrollment disabled")
			backoff = transportRetryMax
		default:
			_ = a.sendUICommand(struct {
				Command   string `json:"cmd"`
				Code      string `json:"code"`
				Hostname  string `json:"hostname"`
				Version   string `json:"version"`
				ExpiresAt int64  `json:"expires_at"`
			}{"pairing", reply.Code, hostname(), a.version, reply.ExpiresAt})
			backoff = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(backoff):
		}
	}
	return false
}
