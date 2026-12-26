// File purpose: Implements explicit agent bootstrap, enrollment, and configuration removal commands.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/provisioning"
	"go.yaml.in/yaml/v3"
)

// agentBootstrapConfig constructs a complete unprovisioned agent configuration.
func agentBootstrapConfig(friendlyName string) config.Agent {
	return config.Agent{
		Agent: config.AgentSettings{
			FriendlyName: friendlyName,
			UISocket:     filepath.Join(config.DefaultRuntimeDir, "ui.sock"),
			LogLevel:     "info",
		},
		CEC: config.CECSettings{Enabled: false, Device: "/dev/cec0"},
	}
}

// writeAgentConfig serializes and atomically writes completed agent configuration.
func writeAgentConfig(path string, cfg config.Agent) error {
	if cfg.Agent.UISocket == filepath.Join(config.DefaultRuntimeDir, "ui.sock") {
		cfg.Agent.UISocket = ""
	}
	if cert, key := config.AgentIdentityPaths(path); cfg.Agent.TLSCert == cert && cfg.Agent.TLSKey == key {
		cfg.Agent.TLSCert, cfg.Agent.TLSKey = "", ""
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return provisioning.WriteServiceFile(path, b, 0o640, "root", "neodse-agent")
}

// The service has stopped. Its dedicated state directory contains only
// regenerated settings and sounds, including any interrupted atomic writes.
func removeEnrollmentFiles(configPath, stateDir string, settings config.AgentSettings) error {
	if err := os.RemoveAll(stateDir); err != nil {
		return err
	}
	certPath, keyPath := config.AgentIdentityPaths(configPath)
	var managed []string
	if settings.TLSKey == keyPath {
		managed = append(managed, keyPath)
	}
	if settings.TLSCert == certPath {
		managed = append(managed, certPath)
	}
	for _, path := range append(managed, configPath) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

const renewIdentityBefore = 30 * 24 * time.Hour

func managedIdentity(path string, settings config.AgentSettings) bool {
	cert, key := config.AgentIdentityPaths(path)
	return settings.TLSCert == cert && settings.TLSKey == key
}

// Called under the enrollment lock. Publish the private key first so a retry
// after interruption can finish issuing its certificate with the same key.
func prepareAgentIdentity(path string, settings config.AgentSettings, create func(string, []byte, os.FileMode, string, string) error) error {
	if !managedIdentity(path, settings) {
		return nil
	}
	_, err := os.Lstat(settings.TLSCert)
	missingCert := errors.Is(err, os.ErrNotExist)
	if err != nil && !missingCert {
		return err
	}

	key, err := config.ReadPrivateFile(settings.TLSKey)
	newKey := missingCert && errors.Is(err, os.ErrNotExist)
	if newKey {
		key, err = device.NewPrivateKey()
	}
	if err != nil {
		return err
	}
	defer clear(key)
	if newKey {
		if err = create(settings.TLSKey, key, 0o640, "root", "neodse-agent"); err != nil {
			return err
		}
	}
	if !missingCert {
		current, err := device.LoadKeyPair(settings.TLSCert, key)
		if err != nil || time.Until(current.Leaf.NotAfter) > renewIdentityBefore {
			return err
		}
	}
	cert, err := device.NewCertificate("NeoDSE display", key)
	if err != nil {
		return err
	}
	if missingCert {
		return create(settings.TLSCert, cert, 0o644, "root", "root")
	}
	return provisioning.AtomicWrite(settings.TLSCert, cert, 0o644)
}

var provisionCommands = []struct{ name, summary string }{
	{"prepare-identity", "Prepare the local device key and certificate for service startup"},
	{"enroll", "Start this display and show its pairing code"},
	{"trust-server", "Verify a renewed controller certificate locally"},
	{"remove-config", "Stop the agent and remove its enrollment"},
}

func isProvisionCommand(name string) bool {
	for _, cmd := range provisionCommands {
		if name == cmd.name {
			return true
		}
	}
	return false
}

func runProvisionCommand(ctx context.Context, args []string, version string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("agent enrollment commands require root")
	}
	name := args[0]
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	absolute := config.DefaultAgentPath
	var origin, ca, friendly string
	if name == "enroll" {
		flags.StringVar(&origin, "server", "", "controller wss://hostname:port")
		flags.StringVar(&friendly, "friendly-name", "", "display label")
	}
	if name == "trust-server" || name == "enroll" {
		flags.StringVar(&ca, "ca-file", "", "trusted controller CA file")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	lock, err := provisioning.LockDirectory(filepath.Dir(absolute))
	if err != nil {
		return err
	}
	defer lock.Close()
	cfg, err := config.LoadAgent(absolute)
	fresh := errors.Is(err, os.ErrNotExist)
	if err != nil && !fresh {
		return fmt.Errorf("existing configuration: %w", err)
	}
	if name == "prepare-identity" {
		if fresh {
			return err
		}
		return prepareAgentIdentity(absolute, cfg.Agent, provisioning.CreateServiceFile)
	}
	if name == "remove-config" {
		if err := provisioning.Run("systemctl", "stop", "neodse-agent.service"); err != nil {
			return err
		}
		if err := removeEnrollmentFiles(absolute, agentStateDir, cfg.Agent); err != nil {
			return err
		}
		return provisioning.Run("systemctl", "try-restart", "neodse-weston.service")
	}
	if name == "trust-server" {
		if fresh {
			return errors.New("enroll the display first")
		}
		cfg.Agent.PinnedCertificate = ""
		cfg.Agent.CAFile = ca
	} else {

		if _, err := config.WSSOrigin(origin); err != nil {
			return err
		}
		if fresh {
			cfg = agentBootstrapConfig(friendly)
			cfg.Transport.URL = origin
			cfg.Agent.TLSCert, cfg.Agent.TLSKey = config.AgentIdentityPaths(absolute)
			cfg.Agent.CAFile = ca
		} else if cfg.Transport.URL != origin || ca != "" && ca != cfg.Agent.CAFile {
			return errors.New("existing enrollment differs; use trust-server for certificate renewal or remove-config for a new identity")
		}
	}
	cfg, err = config.ValidateAgent(cfg)
	if err != nil {
		return err
	}
	if err := confirmTrust(ctx, &cfg); err != nil {
		return err
	}
	if name == "trust-server" {
		if err := writeAgentConfig(absolute, cfg); err != nil {
			return err
		}
		return restartAgent(lock)
	}
	if err := prepareAgentIdentity(absolute, cfg.Agent, provisioning.CreateServiceFile); err != nil {
		return err
	}
	client, _, err := device.Client(cfg.Agent)
	if err != nil {
		return fmt.Errorf("load agent certificate and key: %w", err)
	}
	defer client.CloseIdleConnections()
	// The service can resume pairing from the same key after a reboot.
	if fresh {
		if err = writeAgentConfig(absolute, cfg); err != nil {
			return err
		}
	}
	// A headless installer can see the same code as GTK. The service
	// continues polling after this command exits.
	if reply, err := requestEnrollment(ctx, client, cfg, version); err != nil {
		fmt.Fprintln(os.Stderr, "Controller unavailable. The service will retry enrollment.")
	} else if reply.Disabled {
		fmt.Fprintln(os.Stderr, "New pairing requests are disabled on this controller.")
	} else if reply.AgentID != "" {
		fmt.Fprintf(os.Stdout, "Enrolled display %s\n", reply.AgentID)
	} else {
		fmt.Fprintf(os.Stdout, "Pairing code %s-%s\nApprove in the dashboard before %s.\n", reply.Code[:4], reply.Code[4:], time.Unix(reply.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}
	err = provisioning.Run("systemctl", "enable", "neodse-agent.service")
	if err == nil {
		err = restartAgent(lock)
	}
	return err
}

// The service startup step needs to acquire the same directory lock.
func restartAgent(lock *os.File) error {
	if err := lock.Close(); err != nil {
		return err
	}
	return provisioning.Run("systemctl", "restart", "neodse-agent.service")
}

func confirmTrust(ctx context.Context, cfg *config.Agent) error {
	cert, err := device.Probe(ctx, cfg.Transport.URL, cfg.Agent)
	if err != nil {
		return err
	}
	if cert == nil {
		return nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("an interactive terminal or trusted --ca-file is required")
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Controller %s\nValid %s through %s\nCertificate SHA-256 %s\nCompare this fingerprint with the controller agent listener certificate.\n", cfg.Transport.URL, cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339), device.Fingerprint(cert.Raw))
	answer, err := provisioning.ReadPassphrase(ctx, tty, tty, "Trust this certificate? Type yes: ", 8)
	if err != nil || string(answer) != "yes" {
		return errors.New("certificate trust declined")
	}
	cfg.Agent.PinnedCertificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	return nil
}
