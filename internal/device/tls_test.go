// File purpose: Verifies device identity, controller trust and TLS channel binding.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package device

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
)

func testEndpoint(t *testing.T, ip string, expires time.Time, handler http.HandlerFunc) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Controller"}, IPAddresses: []net.IP{net.ParseIP(ip)}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: expires, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
	s.StartTLS()
	t.Cleanup(s.Close)
	return "wss" + strings.TrimPrefix(s.URL, "https"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestControllerTrustAndIdentity(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	serverKeys := make(chan []byte, 1)
	privatePEM, err := NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := NewCertificate("display", privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := tls.X509KeyPair(certPEM, privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	key := Fingerprint(identity.Leaf.RawSubjectPublicKeyInfo)
	origin, cert := testEndpoint(t, "127.0.0.1", expires, func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) != 1 || Fingerprint(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) != key {
			t.Error("client identity mismatch")
		}
		secret, err := ChannelKey(r.TLS)
		if err != nil {
			t.Error(err)
		}
		serverKeys <- secret
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	other, _ := testEndpoint(t, "127.0.0.1", expires, nil)
	wrongHost, _ := testEndpoint(t, "127.0.0.2", expires, nil)
	expired, _ := testEndpoint(t, "127.0.0.1", time.Now().Add(-time.Hour), nil)
	ctx := t.Context()
	cfg := config.AgentSettings{}
	candidate, err := Probe(ctx, origin, cfg)
	if err != nil || candidate == nil || cert != string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: candidate.Raw})) {
		t.Fatalf("unknown self-signed certificate: %v", err)
	}
	for _, endpoint := range []string{wrongHost, expired, "ws://example.test"} {
		if _, err := Probe(ctx, endpoint, cfg); err == nil {
			t.Errorf("accepted %s", endpoint)
		}
	}
	cfg.PinnedCertificate = cert
	if candidate, err := Probe(ctx, origin, cfg); err != nil || candidate != nil {
		t.Fatalf("pin: %v", err)
	}
	if _, err := Probe(ctx, other, cfg); err == nil {
		t.Fatal("accepted changed controller certificate")
	}
	trust, err := Trust(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = trust.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("accepted absent peer")
	}
	dir := t.TempDir()
	cfg.TLSKey = filepath.Join(dir, "agent.key")
	cfg.TLSCert = filepath.Join(dir, "agent.crt")
	if err = os.WriteFile(cfg.TLSKey, privatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(cfg.TLSCert, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	client, _, err := Client(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https" + strings.TrimPrefix(origin, "wss"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	secret, err := ChannelKey(resp.TLS)
	if err != nil || len(secret) != 32 || !bytes.Equal(secret, <-serverKeys) || resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("TLS channel binding or redirect handling failed: %v", err)
	}
	cfg.PinnedCertificate = ""
	cfg.CAFile = filepath.Join(t.TempDir(), "controller.pem")
	if err = os.WriteFile(cfg.CAFile, []byte(cert), 0644); err != nil {
		t.Fatal(err)
	}
	if candidate, err := Probe(ctx, origin, cfg); err != nil || candidate != nil {
		t.Fatalf("configured CA: %v", err)
	}
	if _, err := Probe(ctx, other, cfg); err == nil {
		t.Fatal("accepted untrusted endpoint with configured CA")
	}
	if err = os.Chmod(cfg.CAFile, 0664); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Client(cfg); err == nil {
		t.Fatal("writable CA file accepted")
	}
}

func TestSettingsCacheKeyBinding(t *testing.T) {
	dir := t.TempDir()
	var cfg config.Agent
	cfg.Transport.URL = "wss://controller.example.test"
	cfg.Agent.TLSKey = filepath.Join(dir, "agent.key")
	if _, err := SettingsCacheKey(cfg); err == nil {
		t.Fatal("derived a cache key without the device key")
	}
	writeKey := func() {
		t.Helper()
		key, err := NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.Agent.TLSKey, key, 0600); err != nil {
			t.Fatal(err)
		}
	}
	derive := func(c config.Agent) []byte {
		t.Helper()
		key, err := SettingsCacheKey(c)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	writeKey()
	original := derive(cfg)
	if len(original) != 32 || !bytes.Equal(original, derive(cfg)) {
		t.Fatal("unchanged configuration must reproduce the same 32-byte cache key")
	}
	other := cfg
	other.Transport.URL = "wss://other.example.test"
	if bytes.Equal(original, derive(other)) {
		t.Fatal("cache key unchanged after switching controllers")
	}
	other = cfg
	other.Agent.CAFile = filepath.Join(dir, "controller.pem")
	if _, err := SettingsCacheKey(other); err == nil {
		t.Fatal("derived a cache key with a missing CA file")
	}
	if err := os.WriteFile(other.Agent.CAFile, []byte("controller trust"), 0644); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(original, derive(other)) {
		t.Fatal("cache key unchanged after changing trust")
	}
	writeKey()
	if bytes.Equal(original, derive(cfg)) {
		t.Fatal("cache key unchanged after replacing the device key")
	}
}

func TestInvalidTrustAndIdentity(t *testing.T) {
	directory := t.TempDir()
	invalid := filepath.Join(directory, "invalid")
	if err := os.WriteFile(invalid, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []config.AgentSettings{{CAFile: invalid}, {CAFile: directory}, {PinnedCertificate: "bad"}, {PinnedCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("broken")}))}} {
		if _, err := Trust(cfg); err == nil {
			t.Error("accepted malformed trust material")
		}
	}
	for _, path := range []string{invalid, directory} {
		if _, _, err := Client(config.AgentSettings{TLSCert: invalid, TLSKey: path}); err == nil {
			t.Error("accepted invalid private identity")
		}
	}
	for _, state := range []*tls.ConnectionState{nil, {Version: tls.VersionTLS12}} {
		if _, err := ChannelKey(state); err == nil {
			t.Error("accepted non-TLS 1.3 connection")
		}
	}
}
