// File purpose: Loads the explicitly configured controller TLS certificate and reports its expiry.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/regularfile"
)

// certificateRenewalWarning is how long before expiry the controller starts
// daily warnings. The proxy rejects an expired controller certificate, which
// stops all display content until the certificate is renewed.
const certificateRenewalWarning = 30 * 24 * time.Hour

// prepareServerCertificate validates configured paths and loads one matching TLS key pair.
func prepareServerCertificate(certPath, keyPath, configPath string) (*tls.Certificate, error) {
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("TLS certificate and key must be configured in %s", configPath)
	}
	certPEM, err := regularfile.Read(certPath, 1<<20, nil)
	if err != nil {
		return nil, fmt.Errorf("read configured TLS certificate: %w", err)
	}
	keyPEM, err := config.ReadPrivateFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read configured TLS key: %w", err)
	}
	defer clear(keyPEM)
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load configured TLS certificate and key: %w", err)
	}
	if certificate.Leaf == nil {
		if certificate.Leaf, err = x509.ParseCertificate(certificate.Certificate[0]); err != nil {
			return nil, fmt.Errorf("parse configured TLS certificate: %w", err)
		}
	}
	return &certificate, nil
}

// listenerTLSConfigs loads both identities before either socket accepts connections.
func listenerTLSConfigs(settings config.ServerSettings, configPath string) (api, agent *tls.Config, err error) {
	apiCert, err := prepareServerCertificate(settings.TLSCert, settings.TLSKey, configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("API TLS setup: %w", err)
	}
	agentCert, err := prepareServerCertificate(settings.AgentTLSCert, settings.AgentTLSKey, configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("agent TLS setup: %w", err)
	}
	if bytes.Equal(apiCert.Leaf.RawSubjectPublicKeyInfo, agentCert.Leaf.RawSubjectPublicKeyInfo) {
		return nil, nil, errors.New("API and agent TLS listeners require distinct private keys")
	}
	api = &tls.Config{Certificates: []tls.Certificate{*apiCert}, MinVersion: tls.VersionTLS13}
	agent = &tls.Config{Certificates: []tls.Certificate{*agentCert}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert, SessionTicketsDisabled: true}
	return api, agent, nil
}

func certificateLabel(listener string) string {
	if listener == "api" {
		return "API"
	}
	return "Agent"
}

// certificateExpiryWarning returns the journal warning for a certificate that
// has expired or expires within the renewal window, or an empty string.
func certificateExpiryWarning(listener string, notAfter, now time.Time) string {
	remaining := notAfter.Sub(now)
	expiry := notAfter.UTC().Format(time.DateOnly)
	switch {
	case remaining <= 0:
		return fmt.Sprintf("! %s certificate expired on %s; for generated certificates use neodse-server renew-certificate --listener %s", certificateLabel(listener), expiry, listener)
	case remaining <= certificateRenewalWarning:
		return fmt.Sprintf("! %s certificate expires on %s (%d days); for generated certificates use neodse-server renew-certificate --listener %s", certificateLabel(listener), expiry, int(remaining.Hours()/24), listener)
	default:
		return ""
	}
}

// reportCertificateExpiry logs the certificate lifetime at startup and checks
// it daily, because a controller can run for longer than the renewal window.
func reportCertificateExpiry(ctx context.Context, listener string, notAfter time.Time, now func() time.Time, report func(string, ...any)) {
	report("| %s certificate valid until %s", certificateLabel(listener), notAfter.UTC().Format(time.DateOnly))
	check := func() {
		if warning := certificateExpiryWarning(listener, notAfter, now()); warning != "" {
			report("%s", warning)
		}
	}
	check()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}
