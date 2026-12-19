// File purpose: Defines controller runtime ownership, API models, and volatile session state.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RealisLux/NeoDSE/internal/auth"
	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/replay"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

const storeOperationTimeout = 6 * time.Second

// Config is the strict controller configuration contract.
type Config = config.Server

// Server owns all dependencies and mutable state for one control-server instance.
type Server struct {
	providers                        []auth.Provider
	loginAttempts, totpAttempts      pairingLimiter
	loginSlots                       chan struct{}
	browserMu                        sync.Mutex
	browsers                         map[sessionKey]*browserSession
	pendingLogins                    map[sessionKey]*pendingLogin
	settingsChanged                  chan struct{}
	pairingRequests, pairingAttempts pairingLimiter

	httpMu        sync.Mutex
	httpClosing   bool
	httpWorkers   sync.WaitGroup
	workers       sync.WaitGroup
	config        Config
	link          *controllerLink
	store         *store.Store
	version       string
	now           func() time.Time
	mu            sync.RWMutex
	sessions      map[string]*agentSession
	helloReplay   *replay.Cache
	verbose       bool
	debug         bool
	sendOverride  func(string, protocol.Frame) error
	displayRelays map[string]*displayRelay // keyed by agent ID, protected with sessions by mu
	auditMu       sync.Mutex
	authFailures  map[string]auditWindow
}

// newServer applies runtime defaults and allocates all volatile controller state.
func newServer(serverConfig Config, version string) *Server {
	if serverConfig.Server.ContentProxy == "" {
		serverConfig.Server.ContentProxy = "127.0.0.1:3128"
	}
	if serverConfig.Server.EventRetentionDays == 0 {
		serverConfig.Server.EventRetentionDays = 30
	}
	if serverConfig.Authentication.IdleMinutes == 0 {
		serverConfig.Authentication.IdleMinutes = 30
	}
	if serverConfig.Authentication.MaxMinutes == 0 {
		serverConfig.Authentication.MaxMinutes = 480
	}
	return &Server{
		loginSlots:      make(chan struct{}, 4),
		browsers:        make(map[sessionKey]*browserSession),
		pendingLogins:   make(map[sessionKey]*pendingLogin),
		settingsChanged: make(chan struct{}, 1),
		config:          serverConfig,
		version:         version,
		now:             time.Now,
		sessions:        make(map[string]*agentSession),
		helloReplay:     replay.New(wire.MaxClockSkew, 8192),
		displayRelays:   make(map[string]*displayRelay),
		verbose:         serverConfig.Server.LogLevel == "verbose",
		debug:           serverConfig.Server.LogLevel == "debug",
	}
}

// boundedStoreContext prevents background protocol and maintenance operations from blocking indefinitely.
func boundedStoreContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), storeOperationTimeout)
}

// agentSession tracks one authenticated agent transport session.
type agentSession struct {
	diagnostics   atomic.Pointer[diagnosticRelay]
	settingsDirty atomic.Bool
	settingsSent  string // protected by sendMu
	report        atomic.Pointer[settings.Report]
	tenantID      string
	sendMu        sync.Mutex // serializes outbound frames and nextSend
	receiveMu     sync.Mutex // serializes inbound effects and lastReceived
	id            string
	connectionID  string
	credential    string
	done          chan struct{}
	keys          map[keyderivation.Purpose][]byte
	nextSend      uint64
	lastReceived  uint64
}

// verbosef writes one operation-level summary when diagnostics are enabled.
// Debug mode includes verbose output.
func (s *Server) verbosef(format string, values ...any) {
	if s.verbose || s.debug {
		log.Printf(format, values...)
	}
}

// playlistRequest is the strict HTTP payload for replacing playlist content.
type playlistRequest struct {
	URLs       []string `json:"urls"`
	Durations  []int    `json:"durations,omitempty"`
	ProxyAllow []string `json:"proxy_allow,omitempty"`
	Interval   int      `json:"interval,omitempty"`
	StartAt    int64    `json:"start_at,omitempty"`
}

// syncRequest is the strict HTTP payload for playlist clock reconciliation.
type syncRequest struct {
	StartAt string `json:"start_at"`
}

// displayVolumeRequest is the strict HTTP payload for absolute CEC volume.
type displayVolumeRequest struct {
	Level *uint8 `json:"level"`
}

// authorizationContextKey prevents collisions with context keys from other packages.
type authorizationContextKey struct{}
