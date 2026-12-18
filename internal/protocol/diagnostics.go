// File purpose: Authenticates bounded, session-owned display diagnostics.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package protocol

const MaxDiagnosticBatch = 20
const MaxDiagnosticMessage = 768

type LogEntry struct {
	Time    int64  `json:"time_us"`
	Service string `json:"service"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

func (e LogEntry) Valid() bool {
	return e.Time > 0 && len(e.Message) > 0 && len(e.Message) <= MaxDiagnosticMessage &&
		(e.Service == "agent" || e.Service == "gtk" || e.Service == "weston") &&
		(e.Level == "error" || e.Level == "warning" || e.Level == "info" || e.Level == "debug")
}

type Diagnostics struct {
	Protocol  int        `json:"protocol"`
	SessionID string     `json:"session_id"`
	Sequence  uint64     `json:"sequence"`
	AgentID   string     `json:"agent_id"`
	StreamID  string     `json:"stream_id"`
	Timestamp string     `json:"timestamp"`
	Action    string     `json:"action"`
	Entries   []LogEntry `json:"entries,omitempty"`
	Signature string     `json:"signature"`
}

func SignDiagnostics(value Diagnostics, key []byte) (string, error) {
	value.Signature = ""
	return sign("diagnostics", value, key)
}
