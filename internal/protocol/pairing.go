// File purpose: Defines the restricted pre-enrollment exchange on the device listener.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package protocol

// PairingRequest provides display hints only. TLS identifies the requesting key.
type PairingRequest struct {
	Hostname     string `json:"hostname"`
	Version      string `json:"version"`
	FriendlyName string `json:"friendly_name,omitempty"`
}

// PairingReply contains either a pending code or the approved device identity.
type PairingReply struct {
	Code         string `json:"code,omitempty"`
	ExpiresAt    int64  `json:"expires_at,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	FriendlyName string `json:"friendly_name,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
}
