// File purpose: Defines the canonical syntax shared by every agent identity boundary.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package identity defines identifiers exchanged across NeoDSE trust boundaries.
package identity

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

// PairingAlphabet omits visually ambiguous I, O, 0 and 1.
const PairingAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

var agentIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// RandomHex encodes size cryptographically random bytes as lowercase hex.
func RandomHex(size int) string {
	data := make([]byte, size)
	rand.Read(data)
	return hex.EncodeToString(data)
}

// ValidAgentID reports whether value is a canonical NeoDSE agent identifier.
// The broadcast identifier is reserved for fleet API routes.
func ValidAgentID(value string) bool {
	return value != "broadcast" && agentIDPattern.MatchString(value)
}

// ValidFriendlyName accepts optional labels that survive both C strings and SQLite storage.
func ValidFriendlyName(value string) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= 32 && !strings.ContainsRune(value, '\x00')
}
