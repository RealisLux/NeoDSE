// File purpose: Coordinates authenticated HTTP forwarding and CONNECT tunnels through small fail-closed stages.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package proxy

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/RealisLux/NeoDSE/internal/destination"
	"github.com/RealisLux/NeoDSE/internal/relay"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

func upstreamOutcome(err error) string {
	if errors.Is(err, errAddressDenied) {
		return "network_denied"
	}
	return "upstream_failed"
}

type proxyRequest struct {
	ctx                context.Context
	cancel             context.CancelFunc
	id                 uint64
	started            time.Time
	agentID            string
	token              string
	outcome            string
	loggedAgentID      string
	destinationHost    string
	destinationPort    string
	protocol           string
	bytesToDestination int64
	bytesToClient      int64
}

type proxyTarget struct {
	scheme  string
	host    string
	port    string
	address string
}

// setLoggedTarget records only a destination that the controller authenticated and validated.
func setLoggedTarget(request *proxyRequest, target proxyTarget) {
	request.destinationHost = target.host
	request.destinationPort = target.port
	request.protocol = target.scheme
}

// handleProxy applies connection limits and authentication before selecting one forwarding mode.
func (p *Proxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r = r.WithContext(ctx)
	request := proxyRequest{id: p.requestID.Add(1), started: time.Now(), ctx: ctx, cancel: cancel}
	if !p.trackRequest(request.id, cancel) {
		http.Error(w, "proxy stopping", http.StatusServiceUnavailable)
		return
	}
	defer p.releaseRequest(request.id)
	// Cancellation must interrupt both a stalled upload and a client that
	// stopped consuming the response before shutdown joins forwarding workers.
	if r.Method != http.MethodConnect {
		ioStopped := make(chan struct{})
		stopIO := context.AfterFunc(ctx, func() {
			response := http.NewResponseController(w)
			_ = response.SetReadDeadline(time.Now())
			_ = response.SetWriteDeadline(time.Now())
			close(ioStopped)
		})
		defer func() {
			if !stopIO() {
				<-ioStopped
			}
		}()
	}

	defer p.logRequestSummary(&request)
	if p.connections != nil {
		select {
		case p.connections <- struct{}{}:
			defer func() { <-p.connections }()
		default:
			request.outcome = "capacity_rejected"
			p.logCapacityRejection("fleet", "proxy.max_connections")
			http.Error(w, "proxy capacity reached", http.StatusServiceUnavailable)
			return
		}
	}

	var credentialReason string
	request.agentID, request.token, credentialReason = p.proxyCredentials(r)
	if credentialReason != "" {
		request.outcome = "authentication_required"
		writeProxyAuthenticationRequired(w)
		return
	}
	if p.localSession != nil {
		session := p.localSession(request.agentID, request.token)
		if session == nil || session.Err() != nil {
			request.outcome = "authentication_required"
			writeProxyAuthenticationRequired(w)
			return
		}
		// End HTTP transfers and hijacked CONNECT tunnels on disconnect,
		// even if the controller has just renewed their authorization.
		stop := context.AfterFunc(session, cancel)
		defer stop()
	}
	target, err := parseProxyTarget(r)
	if err != nil {
		request.outcome = "invalid_target"
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	release := p.authorizeTarget(w, &request, target)
	if release == nil {
		return
	}
	defer release()
	if r.Method == http.MethodConnect {
		p.handleConnect(w, &request, target)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	p.forwardHTTP(w, r, &request, target)
}

// parseProxyTarget accepts a CONNECT authority or an absolute HTTP(S) URL.
func parseProxyTarget(r *http.Request) (proxyTarget, error) {
	if r.Method == http.MethodConnect {
		target, err := parseConnectTarget(r.Host)
		if err != nil {
			return proxyTarget{}, errors.New("invalid CONNECT target")
		}
		return target, nil
	}
	if !r.URL.IsAbs() || r.URL.Hostname() == "" || r.URL.User != nil {
		return proxyTarget{}, errors.New("absolute HTTP URL required")
	}
	if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
		return proxyTarget{}, errors.New("unsupported proxy URL scheme")
	}
	return canonicalTarget(r.URL.Scheme, r.URL.Hostname(), destination.URLPort(r.URL))
}

// authorizeTarget converts backend decisions into the only permitted client responses.
func (p *Proxy) authorizeTarget(w http.ResponseWriter, request *proxyRequest, target proxyTarget) func() {
	issued := time.Now()
	grant := wire.AuthorizeRequest{AgentID: request.agentID, Token: request.token, Host: target.host, Port: target.port, Scheme: target.scheme}
	decision := p.authorize(request.ctx, request.id, grant)
	switch decision {
	case authorizationAllowed:
		// Only the authority's authenticated identity may consume a display's
		// quota. Bad credentials cannot reserve another display's slots.
		if !p.acquireAgentConnection(request.agentID) {
			request.outcome = "capacity_rejected"
			p.logCapacityRejection("display", "proxy.max_agent_connections")
			http.Error(w, "agent proxy capacity reached", http.StatusServiceUnavailable)
			return nil
		}
		release := p.bindLease(request.cancel, grant, issued)
		if release == nil {
			p.releaseAgentConnection(request.agentID)
			request.outcome = "authorization_unavailable"
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
			return nil
		}
		setLoggedTarget(request, target)
		request.loggedAgentID = request.agentID
		return func() {
			release()
			p.releaseAgentConnection(request.agentID)
		}
	case authorizationCredentialsRejected:
		request.outcome = "authentication_required"
		writeProxyAuthenticationRequired(w)
	case authorizationDenied:
		setLoggedTarget(request, target)
		request.loggedAgentID = request.agentID
		request.outcome = "authorization_denied"
		http.Error(w, "forbidden", http.StatusForbidden)
	default:
		request.outcome = "authorization_unavailable"
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
	}
	return nil
}

// forwardHTTP removes hop-by-hop data and streams one authorized upstream response.
func (p *Proxy) forwardHTTP(w http.ResponseWriter, r *http.Request, request *proxyRequest, target proxyTarget) {
	outbound := r.Clone(r.Context())
	outbound.RequestURI = ""
	// Bind both the dial target and HTTP Host header to the destination the
	// controller authorized. A client-supplied Host header must not select a
	// different virtual host on a shared upstream address.
	outbound.URL.Scheme = target.scheme
	outbound.URL.Host = target.address
	outbound.Host = target.address
	removeHopByHopHeaders(outbound.Header)
	outbound.Trailer = nil

	// #nosec G704 -- EXC-PROXY-AUTHORIZED-DIAL: authorization precedes one filtered resolution and a direct approved-IP dial.
	response, err := p.proxyClient.Do(outbound)
	if err != nil {
		request.outcome = upstreamOutcome(err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	removeHopByHopHeaders(response.Header)
	copyHeader(w.Header(), response.Header)
	w.WriteHeader(response.StatusCode)
	bytesCopied, copyErr := io.Copy(streamWriter{ResponseWriter: w, streaming: response.ContentLength < 0}, response.Body)
	request.bytesToClient = bytesCopied
	if copyErr != nil {
		request.outcome = "stream_failed"
		log.Printf("! Proxy response stream failed request_id=%d agent=%s bytes=%d", request.id, request.loggedAgentID, bytesCopied)
		// Headers already reached the client. Abort the response so net/http
		// cannot mark a truncated chunked body as successfully completed.
		// handleProxy's deferred cleanup still releases slots and logs the outcome.
		panic(http.ErrAbortHandler)
	}
	request.outcome = "completed"
}

// handleConnect dials an authorized target and forwards the tunnel.
func (p *Proxy) handleConnect(w http.ResponseWriter, request *proxyRequest, target proxyTarget) {
	dialContext, cancel := context.WithTimeout(request.ctx, 10*time.Second)
	defer cancel()
	upstream, err := p.dialDestination(dialContext, "tcp", target.address)
	if err != nil {
		request.outcome = upstreamOutcome(err)
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	p.establishTunnel(w, upstream, request)
}

// parseConnectTarget requires the standard host:port authority form.
func parseConnectTarget(authority string) (proxyTarget, error) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || port == "" {
		return proxyTarget{}, errors.New("invalid CONNECT target")
	}
	return canonicalTarget("https", host, port)
}

// establishTunnel takes ownership of the hijacked client connection for a bounded relay.
func (p *Proxy) establishTunnel(w http.ResponseWriter, upstream net.Conn, request *proxyRequest) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		request.outcome = "tunnel_failed"
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		request.outcome = "tunnel_failed"
		log.Printf("! Proxy CONNECT hijack failed request_id=%d agent=%s", request.id, request.loggedAgentID)
		return
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(request.ctx, 4*time.Hour)
	defer cancel()
	stopClose := context.AfterFunc(ctx, func() { _ = client.Close(); _ = upstream.Close() })
	defer stopClose()
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		request.outcome = "tunnel_failed"
		return
	}
	if err := buffered.Flush(); err != nil {
		request.outcome = "tunnel_failed"
		return
	}
	if buffered.Reader.Buffered() > 0 {
		_ = upstream.SetWriteDeadline(time.Now().Add(10 * time.Second))
		request.bytesToDestination, err = io.CopyN(upstream, buffered.Reader, int64(buffered.Reader.Buffered()))
		if err != nil {
			request.outcome = "tunnel_failed"
			return
		}
	}
	results := relay.Copy(client, upstream, relay.IdleTimeout)
	request.outcome = "completed"
	for _, result := range results {
		if result.Direction == "client_to_upstream" {
			request.bytesToDestination += result.Bytes
		} else {
			request.bytesToClient = result.Bytes
		}
	}
	if first := results[0]; first.Err != nil {
		log.Printf("! Proxy CONNECT stream ended request_id=%d agent=%s direction=%s bytes=%d", request.id, request.loggedAgentID, first.Direction, first.Bytes)
		request.outcome = "stream_failed"
	}
}

// writeProxyAuthenticationRequired returns the standard renewable Basic-auth challenge.
func writeProxyAuthenticationRequired(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", `Basic realm="NeoDSE"`)
	http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
}

// canonicalTarget ensures dialing and policy use identical destination identities.
func canonicalTarget(scheme, host, port string) (proxyTarget, error) {
	value, err := destination.Canonical(scheme, host, port)
	if err != nil {
		return proxyTarget{}, err
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return proxyTarget{}, err
	}
	return proxyTarget{scheme: parsed.Scheme, host: parsed.Hostname(), port: parsed.Port(), address: parsed.Host}, nil
}

// streamWriter flushes unknown-length responses so live content is not buffered indefinitely.
type streamWriter struct {
	http.ResponseWriter
	streaming bool
}

// Write forwards bytes and flushes incremental responses under the server write deadline.
func (w streamWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	if err == nil && w.streaming {
		err = http.NewResponseController(w.ResponseWriter).Flush()
	}
	return n, err
}
