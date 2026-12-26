// File purpose: Defines the agent volatile runtime ownership, session keys, counters, and diagnostics.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/coder/websocket"
)

// agentConnection owns one authenticated controller transport connection.
type agentConnection struct {
	ws      *websocket.Conn
	control chan func() error
	preview chan func() error
	done    chan struct{}
}

// Config is the strict display-agent configuration contract.
type Config = config.Agent

// Agent owns all dependencies and mutable state for one display-agent instance.
type Agent struct {
	live              atomic.Pointer[liveSettings]
	cache             *settingsCache
	cacheFailed       atomic.Bool
	settingsMu        sync.Mutex
	settingsSocket    os.FileInfo
	settingsWake      chan struct{}
	outputDir         string
	outputWriteFailed atomic.Bool
	sounds            atomic.Pointer[soundCache]

	ctx                    context.Context
	workers                sync.WaitGroup
	config                 Config
	channelKey             []byte
	client                 *http.Client
	commandKeys            *replay.Cache
	started                time.Time
	lastEventID            string
	desiredGeneration      string
	desiredRevision        uint64
	desiredUISocket        os.FileInfo
	rendererRetry          bool
	rendererReconcileMu    sync.Mutex
	rendererReconcileAfter time.Time
	reloadMu               sync.Mutex
	reloadTimer            *time.Timer
	reloadDelay            func() time.Duration
	version                string
	verbose                bool
	debug                  bool
	serialMu               sync.Mutex
	cecMu                  sync.Mutex
	cecDevice              cecAdapter
	cecAudioAddress        uint8
	cecAudioAddressKnown   bool
	stateMu                sync.RWMutex
	cecPower               string
	cecOutput              string
	cecProbeDue            atomic.Bool
	cecCheckedAt           time.Time
	sessionMu              sync.Mutex
	sessionID              string
	sessionKeys            map[keyderivation.Purpose][]byte
	egressSession          context.Context
	stopEgress             context.CancelFunc
	lastInboundSequence    uint64
	nextOutboundSequence   uint64
	transportConnected     atomic.Bool
	transportConnectedOnce atomic.Bool
	sessionProgress        atomic.Uint64
	connection             atomic.Pointer[agentConnection]
	proxyRelayURL          string
	proxyRelayLogMu        sync.Mutex
	proxyRelayLastLog      time.Time
	proxyRelaySuppressed   uint64
	statusMu               sync.Mutex
	statusSocket           os.FileInfo
	statusAck              uiStatusRequest
	proxyRelayFailed       atomic.Bool
	proxyRelayStatus       chan struct{}
	displayWorkers         sync.WaitGroup
	diagnostics            *diagnosticStream
	displayMu              sync.Mutex
	displayStreams         map[string]net.Conn
	vncAuthMu              sync.Mutex
	vncCredentials         map[[32]byte]vncCredential
	vncAuthListener        net.Listener
	restartUI              func() error
	displayController      func(instruction.DisplayOperation) error
	contentRenderer        func(instruction.ContentState) error
}

// installSession derives purpose-separated keys and resets both sequence directions.
func (a *Agent) installSession(sessionID, clientNonce, serverNonce string) error {
	keys, err := keyderivation.DeriveSessionKeys(a.channelKey, a.config.Agent.ID, clientNonce, serverNonce)
	if err != nil {
		return err
	}
	a.sessionMu.Lock()
	a.sessionID = sessionID
	a.sessionKeys = keys
	if a.config.LocalEgress.Enabled {
		a.egressSession, a.stopEgress = context.WithCancel(a.ctx)
	}
	a.lastInboundSequence = 0
	a.nextOutboundSequence = 0
	a.sessionMu.Unlock()
	return nil
}

// clearSession erases session identifiers, keys, and sequence counters after disconnect.
func (a *Agent) clearSession() {
	a.sessionMu.Lock()
	if a.stopEgress != nil {
		a.stopEgress()
		a.egressSession, a.stopEgress = nil, nil
	}
	a.sessionMu.Unlock()
	a.stopDiagnostics("")
	a.closeDisplayStreams()
	// Finish capture before a reconnect can install a new sending authority.
	a.displayWorkers.Wait()
	a.sessionMu.Lock()
	a.sessionID = ""
	a.sessionKeys = nil
	a.lastInboundSequence = 0
	a.nextOutboundSequence = 0
	a.sessionMu.Unlock()
}

// validInbound checks session ownership and ordering while sessionMu is held.
func (a *Agent) validInbound(version int, agentID, sessionID string, sequence uint64) bool {
	return version == protocol.Version && agentID == a.config.Agent.ID && sessionID != "" &&
		sessionID == a.sessionID && sequence == a.lastInboundSequence+1
}

// verifyDesiredState validates and authenticates a complete state before advancing sequence.
func (a *Agent) verifyDesiredState(message protocol.DesiredState) bool {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if !a.validInbound(message.Protocol, message.AgentID, message.SessionID, message.Sequence) {
		return false
	}
	expected, err := protocol.SignDesiredState(message, a.sessionKeys[keyderivation.TransportCommand])
	if err != nil || !protocol.Verify(message.Signature, expected) {
		return false
	}
	generation, generationErr := hex.DecodeString(message.Generation)
	_, timestampErr := time.Parse(time.RFC3339Nano, message.Timestamp)
	if generationErr != nil || len(generation) != 16 || timestampErr != nil || message.EventID == "" || len(message.EventID) > 128 || message.Revision == 0 || (message.Apply != "" && message.Apply != "playback") || message.State.Validate() != nil {
		return false
	}
	if a.desiredGeneration == message.Generation && message.Revision < a.desiredRevision {
		return false
	}
	a.lastInboundSequence = message.Sequence
	return true
}

// commandVerification is the outcome of authenticating one transient command.
type commandVerification int

const (
	commandRejected commandVerification = iota
	commandAccepted
	// commandExpired is authentic and in sequence but too late to execute.
	commandExpired
)

// verifyCommand validates expiry and replay state after authentication and then advances sequence.
func (a *Agent) verifyCommand(message protocol.Command) commandVerification {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if !a.validInbound(message.Protocol, message.AgentID, message.SessionID, message.Sequence) {
		return commandRejected
	}
	expected, err := protocol.SignCommand(message, a.sessionKeys[keyderivation.TransportCommand])
	if err != nil || !protocol.Verify(message.Signature, expected) {
		return commandRejected
	}
	timestamp, timestampErr := time.Parse(time.RFC3339Nano, message.Timestamp)
	expiry, expiryErr := time.Parse(time.RFC3339Nano, message.ExpiresAt)
	now := time.Now().UTC()
	if timestampErr != nil || expiryErr != nil || message.EventID == "" || len(message.EventID) > 128 ||
		!expiry.After(timestamp) || expiry.Sub(timestamp) > 10*time.Minute || message.Command.Validate() != nil {
		return commandRejected
	}
	if now.After(expiry) {
		// The session sequence still rejects any replay of this message.
		a.lastInboundSequence = message.Sequence
		return commandExpired
	}
	if a.commandKeys.Accept(message.EventID, timestamp, now) != nil {
		return commandRejected
	}
	a.lastInboundSequence = message.Sequence
	return commandAccepted
}

// infof writes an operational message through the process-wide redacting logger.
func (a *Agent) infof(format string, values ...any) {
	log.Printf(format, values...)
}

// verbosef writes operation detail only when verbose diagnostics are enabled.
func (a *Agent) verbosef(format string, values ...any) {
	if a.verbose || a.debug || a.operational().Agent.LogLevel == "verbose" || a.operational().Agent.LogLevel == "debug" {
		log.Printf(format, values...)
	}
}

// debugf writes protocol detail only when debug diagnostics are enabled.
func (a *Agent) debugf(format string, values ...any) {
	if a.debug || a.operational().Agent.LogLevel == "debug" {
		log.Printf("debug: "+format, values...)
	}
}

// purposeKey derives a purpose-separated key from the control connection.
func (a *Agent) purposeKey(purpose keyderivation.Purpose) ([]byte, error) {
	return keyderivation.Derive(a.channelKey, a.config.Agent.ID, purpose)
}
