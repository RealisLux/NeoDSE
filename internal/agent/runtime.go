// File purpose: Defines the agent volatile runtime ownership, session keys, counters, and diagnostics.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/logging"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/coder/websocket"
)

// agentConnection owns one authenticated controller transport connection.
type agentConnection struct {
	ctx     context.Context
	ws      *websocket.Conn
	control chan func() error
	preview chan func() error
	done    chan struct{}
}

// Replacing a session drops both sequence counters and all credentials together.
// Applied content and the command replay window survive a reconnect.
type transportSession struct {
	id             string
	keys           map[keyderivation.Purpose][]byte
	received, sent uint64
	ctx            context.Context
	cancel         context.CancelFunc
}

// Config is the strict display-agent configuration contract.
type Config = config.Agent

// Agent owns all dependencies and mutable state for one display-agent instance.
type Agent struct {
	live              atomic.Pointer[settings.Snapshot]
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
	session                transportSession
	transportConnected     atomic.Bool
	transportConnectedOnce atomic.Bool
	sessionProgress        bool
	connection             atomic.Pointer[agentConnection]
	proxyRelayURL          string
	proxyRelayWarnings     logging.WarningLimiter
	statusMu               sync.Mutex
	statusSocket           os.FileInfo
	statusAck              uiStatusRequest
	proxyRelayFailed       atomic.Bool
	proxyRelayStatus       chan struct{}
	displayWorkers         sync.WaitGroup
	diagnostics            *diagnosticStream
	displayMu              sync.Mutex
	display                displayStream
	vncAuthReady           bool
	restartUI              func() error
	displayController      func(instruction.DisplayOperation) error
	contentRenderer        func(instruction.ContentState) error
}

// installSession derives purpose-separated keys and resets both sequence directions.
func (a *Agent) installSession(ctx context.Context, channelKey []byte, sessionID, clientNonce, serverNonce string) error {
	keys, err := keyderivation.DeriveSessionKeys(channelKey, a.config.Agent.ID, clientNonce, serverNonce)
	if err != nil {
		return err
	}
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if a.session.id != "" {
		return errors.New("welcome cannot replace an active session")
	}
	ctx, cancel := context.WithCancel(ctx)
	a.session = transportSession{id: sessionID, keys: keys, ctx: ctx, cancel: cancel}
	return nil
}

// sessionContext binds outbound content and audio requests to their authorizing session.
func (a *Agent) sessionContext() (context.Context, string) {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	return a.session.ctx, a.session.id
}

// The writer has stopped. Revoke session access before joining capture workers.
func (a *Agent) clearSession() {
	a.transportConnected.Store(false)
	a.sessionMu.Lock()
	if a.session.cancel != nil {
		a.session.cancel()
	}
	for _, key := range a.session.keys {
		clear(key)
	}
	a.session = transportSession{}
	a.sessionMu.Unlock()
	a.stopDiagnostics("")
	a.closeDisplayStream("", nil)
	a.displayWorkers.Wait()
}

// validInbound checks session ownership and ordering while sessionMu is held.
func (a *Agent) validInbound(version int, agentID, sessionID string, sequence uint64) bool {
	return version == protocol.Version && agentID == a.config.Agent.ID && sessionID != "" &&
		sessionID == a.session.id && sequence == a.session.received+1
}

// verifyDesiredState validates and authenticates a complete state before advancing sequence.
func (a *Agent) verifyDesiredState(message protocol.DesiredState) bool {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if !a.validInbound(message.Protocol, message.AgentID, message.SessionID, message.Sequence) {
		return false
	}
	expected, err := protocol.SignDesiredState(message, a.session.keys[keyderivation.TransportCommand])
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
	a.session.received = message.Sequence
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
	expected, err := protocol.SignCommand(message, a.session.keys[keyderivation.TransportCommand])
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
		a.session.received = message.Sequence
		return commandExpired
	}
	if a.commandKeys.Accept(message.EventID, timestamp, now) != nil {
		return commandRejected
	}
	a.session.received = message.Sequence
	return commandAccepted
}

// infof writes an operational message through the process-wide redacting logger.
func (a *Agent) infof(format string, values ...any) {
	log.Printf(format, values...)
}

// verbosef writes operation detail only when verbose diagnostics are enabled.
func (a *Agent) verbosef(format string, values ...any) {
	if level := a.operational().Values.LogLevel; a.verbose || a.debug || level == "verbose" || level == "debug" {
		log.Printf(format, values...)
	}
}

// debugf writes protocol detail only when debug diagnostics are enabled.
func (a *Agent) debugf(format string, values ...any) {
	if a.debug || a.operational().Values.LogLevel == "debug" {
		log.Printf("debug: "+format, values...)
	}
}
