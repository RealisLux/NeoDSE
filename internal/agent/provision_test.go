// File purpose: Verifies Go-owned agent provisioning defaults and strict configuration decoding.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/provisioning"
	"github.com/coder/websocket"
)

func TestAgentIdentityCreationAndRetry(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := config.AgentIdentityPaths(filepath.Join(dir, "agent.yaml"))
	if certPath != filepath.Join(dir, "agent.crt") || keyPath != filepath.Join(dir, "agent.key") {
		t.Fatal("unexpected agent identity paths")
	}
	path := filepath.Join(dir, "agent.yaml")
	const minimal = "transport:\n  url: wss://signage.example.net:8443\n"
	if err := os.WriteFile(path, []byte(minimal), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadAgent(path)
	if err != nil || cfg.Agent.TLSCert != certPath || cfg.Agent.TLSKey != keyPath {
		t.Fatal("could not resolve default identity", err)
	}
	settings := cfg.Agent
	interrupted := errors.New("certificate write interrupted")
	failCert := true
	create := func(path string, data []byte, mode os.FileMode, owner, group string) error {
		if owner != "root" {
			t.Fatal("unexpected owner")
		}
		switch path {
		case keyPath:
			if mode != 0640 || group != "neodse-agent" {
				t.Fatal("unexpected private key permissions")
			}
		case certPath:
			if mode != 0644 || group != "root" {
				t.Fatal("unexpected certificate permissions")
			}
			if failCert {
				return interrupted
			}
		default:
			t.Fatal("unexpected identity file")
		}
		return provisioning.AtomicCreateOwned(path, data, mode, os.Geteuid(), os.Getegid())
	}
	if err := prepareAgentIdentity(path, settings, create); !errors.Is(err, interrupted) {
		t.Fatalf("interrupted enrollment: %v", err)
	}
	original, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	failCert = false
	for range 2 {
		if err := prepareAgentIdentity(path, settings, create); err != nil {
			t.Fatal(err)
		}
	}
	key, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(key, original) {
		t.Fatal("retry replaced the private key")
	}
	cert, err := os.ReadFile(certPath)
	if err != nil || bytes.Contains(cert, []byte("PRIVATE KEY")) || bytes.Contains(key, []byte("CERTIFICATE")) {
		t.Fatal("expected separate PEM files")
	}
	if _, err := tls.X509KeyPair(cert, key); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != minimal {
		t.Fatal("startup changed the controller configuration", err)
	}
	settings.TLSCert = filepath.Join(dir, "externally-managed.crt")
	settings.TLSKey = filepath.Join(dir, "externally-managed.key")
	if err := prepareAgentIdentity(path, settings, create); err != nil {
		t.Fatal("tried to create external identity", err)
	}
}

func TestRemoveEnrollmentFiles(t *testing.T) {
	for _, tc := range []struct{ key, cert bool }{{true, true}, {false, false}, {true, false}, {false, true}} {
		dir := t.TempDir()
		configPath := filepath.Join(dir, "agent.yaml")
		cert, key := config.AgentIdentityPaths(configPath)
		if !tc.cert {
			cert = filepath.Join(dir, "pki.crt")
		}
		if !tc.key {
			key = filepath.Join(dir, "pki.key")
		}
		for _, path := range []string{configPath, cert, key} {
			if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		state := filepath.Join(dir, "state")
		if err := os.MkdirAll(filepath.Join(state, "sounds"), 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"settings.json", "sounds/clip.wav"} {
			if err := os.WriteFile(filepath.Join(state, name), []byte("private"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := removeEnrollmentFiles(configPath, state, config.AgentSettings{TLSCert: cert, TLSKey: key}); err != nil {
			t.Fatal(err)
		}
		for path, removed := range map[string]bool{configPath: true, state: true, key: tc.key, cert: tc.cert} {
			_, err := os.Stat(path)
			if removed && !errors.Is(err, os.ErrNotExist) || !removed && err != nil {
				t.Fatalf("expected removed=%t for %s: %v", removed, path, err)
			}
		}
	}
}

// TestUsageListsProvisionCommands keeps every documented root command
// discoverable from neodse-agent --help.
func TestUsageListsProvisionCommands(t *testing.T) {
	var output strings.Builder
	flags := flag.NewFlagSet("neodse-agent", flag.ContinueOnError)
	flags.SetOutput(&output)
	provisionCommands.Usage(flags)
	for _, name := range []string{"prepare-identity", "enroll", "trust-server", "remove-config"} {
		if !provisionCommands.Contains(name) || !strings.Contains(output.String(), "\n  "+name+" ") {
			t.Errorf("command %s is not dispatched or not listed in:\n%s", name, output.String())
		}
	}
	if provisionCommands.Contains("--config") {
		t.Fatal("a service flag was treated as a provisioning command")
	}
}

// Exercise the file-only setup with a private trust anchor, without needing
// root or the packaged service accounts in the test environment.
func TestFirstStartEnrollment(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/enroll" || len(r.TLS.PeerCertificates) != 1 {
			t.Error("missing enrollment identity")
			http.Error(w, "invalid request", http.StatusForbidden)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer ws.CloseNow()
		if _, _, err = ws.Read(r.Context()); err != nil {
			t.Error(err)
			return
		}
		if err = ws.Write(r.Context(), websocket.MessageText, []byte(`{"disabled":true}`)); err != nil {
			t.Error(err)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(dir, "controller.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.yaml")
	data := "transport:\n  url: wss" + strings.TrimPrefix(server.URL, "https") + "\nagent:\n  ca_file: " + ca + "\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = prepareAgentIdentity(path, cfg.Agent, func(path string, data []byte, mode os.FileMode, _, _ string) error {
		return provisioning.AtomicCreateOwned(path, data, mode, os.Geteuid(), os.Getegid())
	}); err != nil {
		t.Fatal(err)
	}
	client, _, err := device.Client(cfg.Agent)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	reply, err := requestEnrollment(t.Context(), client, cfg, "test")
	if err != nil || !reply.Disabled {
		t.Fatal("enrollment did not reach the controller", err)
	}
}

// Advance from a fresh certificate through the renewal window without
// depending on the host clock or service accounts.
func TestAgentIdentityRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "agent.yaml")
		cert, key := config.AgentIdentityPaths(path)
		cfg := config.AgentSettings{TLSCert: cert, TLSKey: key}
		prepare := func() {
			t.Helper()
			err := prepareAgentIdentity(path, cfg, func(path string, data []byte, mode os.FileMode, _, _ string) error {
				return provisioning.AtomicCreateOwned(path, data, mode, os.Geteuid(), os.Getegid())
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		prepare()
		original, err := os.ReadFile(key)
		if err != nil {
			t.Fatal(err)
		}
		first, err := device.LoadKeyPair(cert, original)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(first.Leaf.NotAfter) - renewIdentityBefore - time.Hour)
		prepare()
		before, err := device.LoadKeyPair(cert, original)
		if err != nil || !first.Leaf.Equal(before.Leaf) {
			t.Fatal("premature renewal", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := &Agent{}
		a.watchIdentity(ctx, first.Leaf.NotAfter, true, cancel)
		if ctx.Err() == nil {
			t.Fatal("packaged agent did not restart for renewal")
		}
		restart := func() { t.Fatal("restart loop or external renewal") }
		a.watchIdentity(t.Context(), first.Leaf.NotAfter, true, restart)
		a.watchIdentity(t.Context(), first.Leaf.NotAfter, false, restart)
		prepare()
		current, err := device.LoadKeyPair(cert, original)
		if err != nil || !current.Leaf.NotAfter.After(first.Leaf.NotAfter) ||
			!bytes.Equal(first.Leaf.RawSubjectPublicKeyInfo, current.Leaf.RawSubjectPublicKeyInfo) {
			t.Fatal("renewal failed to extend the original enrollment", err)
		}
		other, err := device.NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key, other, 0600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(current.Leaf.NotAfter))
		if err := prepareAgentIdentity(path, cfg, nil); err == nil {
			t.Fatal("renewed with a mismatched key")
		}
	})
}
