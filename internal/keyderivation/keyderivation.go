// File purpose: Derives purpose- and session-separated keys from TLS exporter material and proxy secrets.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package keyderivation turns input key material into purpose-specific keys.
package keyderivation

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/RealisLux/NeoDSE/internal/wire"
)

// Sizes of the input key and of every key derived from it.
const (
	PSKBytes = 32
	KeyBytes = 32
)

// Purpose identifies a cryptographically separated use of agent key material.
type Purpose string

// Key purposes. ProxyInternal authenticates the local proxy. All transport
// and browser keys belong to one authenticated connection.
const (
	TransportHandshake   Purpose = "transport-handshake"
	TransportCommand     Purpose = "transport-command"
	TransportStatus      Purpose = "transport-status"
	TransportReceipt     Purpose = "transport-receipt"
	TransportDisplay     Purpose = "transport-display"
	TransportDiagnostics Purpose = "transport-diagnostics"
	ProxyClient          Purpose = "proxy-client"
	ProxyInternal        Purpose = "proxy-internal"
)

// ParsePSK decodes the canonical 64-character hexadecimal PSK representation.
func ParsePSK(value string) ([]byte, error) {
	if len(value) != PSKBytes*2 {
		return nil, fmt.Errorf("PSK must be exactly %d bytes encoded as %d hexadecimal characters", PSKBytes, PSKBytes*2)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decode PSK: %w", err)
	}
	return decoded, nil
}

// DeriveSession derives a connection-specific key. Both nonces are generated
// independently during the authenticated handshake, so captured application
// frames cannot be replayed in a later connection.
func DeriveSession(material []byte, agentID, clientNonce, serverNonce string, purpose Purpose) ([]byte, error) {
	salt, err := sessionSalt(clientNonce, serverNonce)
	if err != nil {
		return nil, err
	}
	return derive(material, salt, "session", agentID, purpose)
}

func sessionSalt(clientNonce, serverNonce string) ([]byte, error) {
	if len(clientNonce) != 64 || len(serverNonce) != 64 {
		return nil, errors.New("handshake nonces must be 32 bytes encoded as hexadecimal")
	}
	return hex.DecodeString(clientNonce + serverNonce)
}

// sessionPurposes are the keys of one authenticated agent session. The
// handshake key is derived separately from the TLS exporter with Derive.
var sessionPurposes = []Purpose{TransportCommand, TransportStatus, TransportReceipt, TransportDisplay, TransportDiagnostics, ProxyClient}

// DeriveSessionKeys derives every key of one authenticated agent session, so
// the agent and the controller always hold the same set.
func DeriveSessionKeys(material []byte, agentID, clientNonce, serverNonce string) (map[Purpose][]byte, error) {
	salt, err := sessionSalt(clientNonce, serverNonce)
	if err != nil {
		return nil, err
	}
	keys := make(map[Purpose][]byte, len(sessionPurposes))
	for _, purpose := range sessionPurposes {
		key, err := derive(material, salt, "session", agentID, purpose)
		if err != nil {
			return nil, err
		}
		keys[purpose] = key
	}
	return keys, nil
}

// Derive uses HKDF-SHA-256 to bind a key to the protocol, agent, and purpose.
func Derive(material []byte, agentID string, purpose Purpose) ([]byte, error) {
	return derive(material, nil, "agent", agentID, purpose)
}

func derive(material, salt []byte, domain, agentID string, purpose Purpose) ([]byte, error) {
	if len(material) != KeyBytes {
		return nil, fmt.Errorf("key material must be exactly %d bytes", KeyBytes)
	}
	if strings.TrimSpace(agentID) == "" || purpose == "" || strings.ContainsRune(agentID, '\x00') || strings.ContainsRune(string(purpose), '\x00') {
		return nil, errors.New("agent ID and key purpose must be nonempty and cannot contain NUL")
	}
	info := fmt.Sprintf("neodse/v%d\x00%s\x00%s\x00%s", wire.ProtocolVersion, domain, agentID, purpose)
	return hkdf.Key(sha256.New, material, salt, info, KeyBytes)
}

// DeriveHex returns a derived key in its lowercase hexadecimal representation.
func DeriveHex(material []byte, agentID string, purpose Purpose) (string, error) {
	key, err := Derive(material, agentID, purpose)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(key), nil
}
