// File purpose: Verifies Go-owned agent provisioning defaults and strict configuration decoding.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"crypto/tls"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/provisioning"
)

func TestAgentIdentityCreationAndRetry(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := agentIdentityPaths(filepath.Join(dir, "agent.yaml"))
	if certPath != filepath.Join(dir, "agent.crt") || keyPath != filepath.Join(dir, "agent.key") {
		t.Fatal("unexpected agent identity paths")
	}
	settings := config.AgentSettings{ID: "display", TLSCert: certPath, TLSKey: keyPath}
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
	if err := ensureAgentIdentity(settings, create); !errors.Is(err, interrupted) {
		t.Fatalf("interrupted enrollment: %v", err)
	}
	original, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	failCert = false
	for range 2 {
		if err := ensureAgentIdentity(settings, create); err != nil {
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
}

func TestRemoveEnrollmentFiles(t *testing.T) {
	for _, tc := range []struct{ key, cert bool }{{true, true}, {false, false}, {true, false}, {false, true}} {
		dir := t.TempDir()
		configPath := filepath.Join(dir, "agent.yaml")
		cert, key := agentIdentityPaths(configPath)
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
		if err := removeEnrollmentFiles(configPath, config.AgentSettings{TLSCert: cert, TLSKey: key}); err != nil {
			t.Fatal(err)
		}
		for path, removed := range map[string]bool{configPath: true, key: tc.key, cert: tc.cert} {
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
	writeAgentUsage(flags)
	for _, name := range []string{"enroll", "trust-server", "remove-config"} {
		if !isProvisionCommand(name) || !strings.Contains(output.String(), "\n  "+name+" ") {
			t.Errorf("command %s is not dispatched or not listed in:\n%s", name, output.String())
		}
	}
	if isProvisionCommand("--config") {
		t.Fatal("a service flag was treated as a provisioning command")
	}
}
