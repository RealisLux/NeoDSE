// File purpose: Defines explicit-proxy dependencies, connection limits, and diagnostic state.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package proxy

import (
	"context"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RealisLux/NeoDSE/internal/logging"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

// Proxy owns the dependencies and mutable state of one explicit-proxy instance.
type Proxy struct {
	listen, backendURL string
	leaseMu            sync.Mutex
	leases             map[wire.AuthorizeRequest]*authorizationLease
	leaseWorkers       sync.WaitGroup
	requestWorkers     sync.WaitGroup
	requestCancels     map[uint64]context.CancelFunc
	leaseDuration      time.Duration
	stopping           bool
	backendClient      *http.Client
	proxyClient        *http.Client
	requestID          atomic.Uint64
	internalToken      string
	localAuthorizeURL  string
	localSession       func(agentID, token string) context.Context
	authorizedNetworks []netip.Prefix
	connections        chan struct{}
	agentMu            sync.Mutex
	agentConnections   map[string]int
	agentLimit         int
	capacityWarnings   logging.WarningLimiter
	backendWarnings    logging.WarningLimiter
	policyWarnings     logging.WarningLimiter
	verbose            bool
	debug              bool
	dialOverride       func(context.Context, string, string) (net.Conn, error)
}

// acquireAgentConnection reserves one of the bounded per-agent connection slots.
func (p *Proxy) acquireAgentConnection(agentID string) bool {
	p.agentMu.Lock()
	defer p.agentMu.Unlock()
	if p.agentConnections == nil {
		p.agentConnections = make(map[string]int)
	}
	if p.agentConnections[agentID] >= p.agentLimit {
		return false
	}
	p.agentConnections[agentID]++
	return true
}

// logCapacityRejection reports refused connections at the default level. Pages
// whose subresources are refused render only partially, so operators need this
// signal; repeated rejections within the interval are counted instead. The
// warning never repeats a client-supplied identity or credential.
func (p *Proxy) logCapacityRejection(scope, setting string) {
	if suppressed, ok := p.capacityWarnings.Allow(time.Now()); ok {
		log.Printf("! Proxy %s connection capacity reached suppressed=%d; raise %s", scope, suppressed, setting)
	}
}

// logAuthorizationUnavailable reports that the controller could not decide a
// request, for example while its database is locked. Displays keep retrying
// during such an outage, so repeats within the interval are counted instead.
// The controller has not authenticated the request yet, so the warning never
// repeats its claimed identity.
func (p *Proxy) logAuthorizationUnavailable(requestID uint64, detail string) {
	if suppressed, ok := p.backendWarnings.Allow(time.Now()); ok {
		log.Printf("! Proxy authorization unavailable request_id=%d %s suppressed=%d", requestID, detail, suppressed)
	}
}

// releaseAgentConnection returns a reserved per-agent slot after request completion.
func (p *Proxy) releaseAgentConnection(agentID string) {
	p.agentMu.Lock()
	defer p.agentMu.Unlock()
	if p.agentConnections[agentID] <= 1 {
		delete(p.agentConnections, agentID)
		return
	}
	p.agentConnections[agentID]--
}

// verboseLog writes one structured request-level diagnostic when verbose
// diagnostics are enabled. Debug mode includes verbose output.
func (p *Proxy) verboseLog(message string, attributes ...any) {
	if p.verbose || p.debug {
		slog.Info(message, attributes...)
	}
}

// debugLog writes one structured request-processing diagnostic in debug mode.
func (p *Proxy) debugLog(message string, attributes ...any) {
	if p.debug {
		slog.Info(message, attributes...)
	}
}

// logRequestSummary writes one redacted proxy outcome through the normal service logger.
func (p *Proxy) logRequestSummary(request *proxyRequest) {
	if request == nil {
		return
	}
	outcome := request.outcome
	if !p.verbose && !p.debug {
		switch outcome {
		case "authorization_denied", "network_denied", "upstream_failed":
			if ignored, ok := p.policyWarnings.Allow(time.Now()); ok {
				slog.Warn("Proxy content unavailable", "outcome", outcome, "agent_id", request.loggedAgentID, "suppressed", ignored)
			}
		}
		return
	}
	if outcome == "" {
		outcome = "internal_error"
	}
	duration := max(time.Since(request.started).Milliseconds(), 0)
	attributes := []any{
		"request_id", request.id,
		"outcome", outcome,
		"duration_ms", duration,
		"bytes_to_destination", request.bytesToDestination,
		"bytes_to_client", request.bytesToClient,
	}
	if request.loggedAgentID != "" {
		attributes = append(attributes, "agent_id", request.loggedAgentID)
	}
	if request.target.host != "" {
		attributes = append(attributes,
			"destination_host", request.target.host,
			"destination_port", request.target.port,
			"protocol", request.target.scheme,
		)
	}
	p.verboseLog("proxy request", attributes...)
}

type authorizationDecision uint8

const (
	authorizationUnavailable authorizationDecision = iota
	authorizationCredentialsRejected
	authorizationDenied
	authorizationAllowed
)
