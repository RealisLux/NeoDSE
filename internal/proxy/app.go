// File purpose: Wires and serves the authenticated explicit proxy application.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package proxy implements the NeoDSE explicit-proxy application.
package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/RealisLux/NeoDSE/internal/cli"
	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/netlimit"
	"github.com/RealisLux/NeoDSE/internal/proxyauth"
	"github.com/RealisLux/NeoDSE/internal/regularfile"
)

// Config is the strict explicit-proxy configuration contract.
type Config = config.Proxy

// Run loads proxy configuration and serves requests until ctx is cancelled.
func Run(ctx context.Context, args []string, buildVersion string) error {
	version := buildVersion
	if version == "" {
		version = "dev"
	}
	options, err := cli.Parse("neodse-proxy", config.DefaultProxyPath, args, nil)
	if err != nil {
		return err
	}
	loaded, err := config.LoadProxy(options.ConfigPath)
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	loaded.Proxy.LogLevel = options.LogLevel(loaded.Proxy.LogLevel)
	proxy, err := newConfiguredProxy(loaded)
	if err != nil {
		return err
	}
	return proxy.serve(ctx, version)
}

// newConfiguredProxy derives credentials, trust roots, network policy, and bounded HTTP clients.
func newConfiguredProxy(loaded Config) (*Proxy, error) {
	internalToken, err := proxyauth.InternalToken(loaded.Proxy.InternalPSK)
	if err != nil {
		return nil, fmt.Errorf("internal proxy credential: %w", err)
	}
	rootCAs, err := proxyRootCAs(loaded.Proxy.TLSCA)
	if err != nil {
		return nil, err
	}
	proxy := &Proxy{
		listen: loaded.Proxy.Listen, backendURL: loaded.Proxy.BackendURL,
		internalToken: internalToken, authorizedNetworks: loaded.Proxy.AuthorizedNetworks,
		connections: make(chan struct{}, loaded.Proxy.MaxConnections), agentLimit: loaded.Proxy.MaxAgentConnections,
		agentConnections: make(map[string]int), verbose: loaded.Proxy.LogLevel == "verbose",
		debug: loaded.Proxy.LogLevel == "debug",
	}
	proxy.backendClient = newBackendClient(rootCAs)
	proxy.proxyClient = newForwardingClient(proxy)
	return proxy, nil
}

// proxyRootCAs loads an optional private controller CA into the system trust pool.
func proxyRootCAs(path string) (*x509.CertPool, error) {
	rootCAs, err := x509.SystemCertPool()
	if err != nil {
		rootCAs = x509.NewCertPool()
	}
	if path == "" {
		return rootCAs, nil
	}
	certificate, err := regularfile.ReadCertificate(path)
	if err != nil {
		return nil, fmt.Errorf("read proxy backend CA: %w", err)
	}
	if !rootCAs.AppendCertsFromPEM(certificate) {
		return nil, errors.New("proxy backend CA contains no valid certificates")
	}
	return rootCAs, nil
}

// newBackendClient creates the short-deadline client used only for authorization decisions.
func newBackendClient(rootCAs *x509.CertPool) *http.Client {
	// Authorization is meaningful only at the configured authority. Redirects
	// can disclose our internal credential and accept a different host's decision.
	return &http.Client{Timeout: 5 * time.Second, CheckRedirect: returnRedirectResponse, Transport: &http.Transport{
		Proxy: nil, DialContext: dialIPv4Context, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout: 30 * time.Second, TLSClientConfig: &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS13},
	}}
}

// dialIPv4Context enforces IPv4-only backend connectivity.
func dialIPv4Context(ctx context.Context, _, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, "tcp4", address)
}

// newForwardingClient creates the SSRF-filtered client used for authorized HTTP content.
func newForwardingClient(proxy *Proxy) *http.Client {
	return &http.Client{CheckRedirect: returnRedirectResponse, Transport: &http.Transport{
		Proxy: nil, DialContext: proxy.safeDialContext, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second, MaxResponseHeaderBytes: 1 << 20,
		MaxIdleConns: 128, MaxIdleConnsPerHost: 16,
	}}
}

// serve owns the listener and HTTP shutdown lifecycle for one configured proxy.
func (p *Proxy) serve(ctx context.Context, version string) error {
	log.Printf("| NeoDSE explicit proxy starting version=%s listen=%s backend=%s log_level=%s internal_credential_configured=%t",
		version, p.listen, p.backendURL, effectiveLogLevel(p), p.internalToken != "")
	connections, perSource := cap(p.connections), p.agentLimit
	// Count sockets before HTTP parsing, with bounded headroom for idle and
	// reconnecting clients. A claimed agent ID cannot select this source quota.
	admission, err := netlimit.New(connections+min(connections, 128), perSource+min(perSource, 8))
	if err != nil {
		return fmt.Errorf("proxy connection limits: %w", err)
	}
	listenerConfig := net.ListenConfig{}
	listener, err := listenerConfig.Listen(ctx, "tcp4", p.listen)
	if err != nil {
		return fmt.Errorf("proxy listen: %w", err)
	}
	defer listener.Close()
	return p.serveListener(ctx, admission.Wrap(listener))
}

// ServeLocal uses the enrolled device transport only for policy lookups. Content
// gets a separate client with no device credentials or environment proxy.
func ServeLocal(ctx context.Context, listener net.Listener, cfg config.Agent, client *http.Client, limit int, session func(string, string) context.Context) error {
	defer listener.Close()
	if !cfg.LocalEgress.Enabled || session == nil || len(cfg.LocalEgress.AuthorizedNetworks) == 0 {
		return errors.New("local egress is not configured")
	}
	origin, err := config.WSSOrigin(cfg.Transport.URL)
	if err != nil {
		return err
	}
	admission, err := netlimit.New(limit, limit)
	if err != nil {
		return err
	}
	p := &Proxy{
		localSession:       session,
		localAuthorizeURL:  "https://" + origin.Host + "/v2/content/" + cfg.Agent.ID + "/authorize",
		backendClient:      &http.Client{Transport: client.Transport, Timeout: 5 * time.Second, CheckRedirect: returnRedirectResponse},
		authorizedNetworks: cfg.LocalEgress.AuthorizedNetworks,
		connections:        make(chan struct{}, limit), agentLimit: limit,
	}
	p.proxyClient = newForwardingClient(p)
	return p.serveListener(ctx, admission.Wrap(listener))
}

func (p *Proxy) serveListener(ctx context.Context, listener net.Listener) error {
	server := &http.Server{
		Handler: http.HandlerFunc(p.handleProxy), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 32 << 10, ErrorLog: log.Default(),
	}
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Serve(listener) }()
	var runErr error
	select {
	case <-ctx.Done():
	case err := <-serveErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			runErr = fmt.Errorf("proxy server stopped: %w", err)
		}
	}
	p.stopLeases()
	shutdownContext, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownContext); err != nil {
		_ = server.Close()
		if runErr == nil {
			runErr = fmt.Errorf("proxy shutdown: %w", err)
		}
	}
	if p.backendClient != nil {
		p.backendClient.CloseIdleConnections()
	}
	if p.proxyClient != nil {
		p.proxyClient.CloseIdleConnections()
	}
	return runErr
}

// returnRedirectResponse prevents the proxy client from following a newly unauthorized target.
func returnRedirectResponse(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// effectiveLogLevel returns the most detailed enabled proxy diagnostic level.
func effectiveLogLevel(proxy *Proxy) string {
	if proxy.debug {
		return "debug"
	}
	if proxy.verbose {
		return "verbose"
	}
	return "info"
}
