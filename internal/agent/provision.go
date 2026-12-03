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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/device"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/provisioning"
	"github.com/coder/websocket"
	"go.yaml.in/yaml/v3"
)

// agentBootstrapConfig constructs a complete unprovisioned agent configuration.
func agentBootstrapConfig(agentID, friendlyName string) config.Agent {
	return config.Agent{
		Agent: config.AgentSettings{
			ID:           agentID,
			FriendlyName: friendlyName,
			UISocket:     filepath.Join(config.DefaultRuntimeDir, "ui.sock"),
			LogLevel:     "info",
		},
		Serial: config.SerialSettings{
			Enabled:           false,
			Port:              "/dev/ttyUSB0",
			Baudrate:          9600,
			ResponseTimeoutMS: 5000,
		},
		Sound: config.SoundSettings{
			Info:     "/usr/share/neodse/info.wav",
			Warning:  "/usr/share/neodse/warning.wav",
			Critical: "/usr/share/neodse/critical.wav",
		},
		CEC: config.CECSettings{Enabled: false, Device: "/dev/cec0"},
	}
}

// writeAgentConfig serializes and atomically writes completed agent configuration.
func writeAgentConfig(path string, cfg config.Agent) error {
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return provisioning.WriteServiceFile(path, b, 0o640, "root", "neodse-agent")
}

// agentIdentityPaths places the certificate and private key beside the agent configuration.
func agentIdentityPaths(configPath string) (string, string) {
	stem, ok := strings.CutSuffix(configPath, ".yaml")
	if !ok {
		stem = configPath + ".agent"
	}
	return stem + ".crt", stem + ".key"
}

func removeEnrollmentFiles(configPath string, settings config.AgentSettings) error {
	certPath, keyPath := agentIdentityPaths(configPath)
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

// ensureAgentIdentity runs under the enrollment directory lock. Publish the private key first
// so a retry after interruption can finish issuing its certificate with the same key.
func ensureAgentIdentity(settings config.AgentSettings, create func(string, []byte, os.FileMode, string, string) error) error {
	if _, err := os.Lstat(settings.TLSCert); !errors.Is(err, os.ErrNotExist) {
		return err
	}

	key, err := config.ReadPrivateFile(settings.TLSKey)
	newKey := errors.Is(err, os.ErrNotExist)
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
	cert, err := device.NewCertificate(settings.ID, key)
	if err != nil {
		return err
	}
	return create(settings.TLSCert, cert, 0o644, "root", "root")
}

var provisionCommands = []struct{ name, summary string }{
	{"enroll", "Register this display using a controller invitation"},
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

func runProvisionCommand(ctx context.Context, args []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("agent enrollment commands require root")
	}
	name := args[0]
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	path := flags.String("config", config.DefaultAgentPath, "agent configuration file")
	var origin, id, ca, friendly string
	if name == "enroll" {
		flags.StringVar(&origin, "server", "", "controller wss://hostname:port")
		flags.StringVar(&id, "id", "", "display identifier")
		flags.StringVar(&friendly, "friendly-name", "", "display label")
	}
	if name != "remove-config" {
		flags.StringVar(&ca, "ca-file", "", "trusted controller CA file")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	absolute, err := filepath.Abs(*path)
	if err != nil {
		return err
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
	if name == "remove-config" {
		if _, err := provisioning.Run("", "systemctl", "stop", "neodse-agent.service"); err != nil {
			return err
		}
		return removeEnrollmentFiles(absolute, cfg.Agent)
	}
	if name == "trust-server" {
		if fresh {
			return errors.New("enroll the display first")
		}
		cfg.Agent.PinnedCertificate = ""
		cfg.Agent.CAFile = ca
	} else {
		if !identity.ValidAgentID(id) {
			return errors.New("valid --id is required")
		}
		if _, err := config.WSSOrigin(origin); err != nil {
			return err
		}
		if fresh {
			cfg = agentBootstrapConfig(id, friendly)
			cfg.Transport.URL = origin
			cfg.Agent.TLSCert, cfg.Agent.TLSKey = agentIdentityPaths(absolute)
			cfg.Agent.CAFile = ca
		} else if cfg.Agent.ID != id || cfg.Transport.URL != origin || ca != "" && ca != cfg.Agent.CAFile {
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
		_, err := provisioning.Run("", "systemctl", "restart", "neodse-agent.service")
		return err
	}
	token, err := provisioning.ReadPassphrase(ctx, os.Stdin, os.Stderr, "One-time invitation: ", 64)
	if err != nil {
		return err
	}
	defer clear(token)
	if len(token) != 64 {
		return errors.New("expected a 64-character invitation")
	}
	if err := ensureAgentIdentity(cfg.Agent, provisioning.CreateServiceFile); err != nil {
		return err
	}
	client, err := device.Client(cfg.Agent)
	if err != nil {
		return fmt.Errorf("load agent certificate and key: %w", err)
	}
	defer client.CloseIdleConnections()
	// Save endpoint, trust, and identity before redemption. A lost response can be recovered by starting the service.
	if fresh {
		if err = writeAgentConfig(absolute, cfg); err != nil {
			return err
		}
	}
	if err = redeemInvitation(ctx, client, cfg, token); err != nil {
		return err
	}
	_, err = provisioning.Run("", "systemctl", "enable", "neodse-agent.service")
	if err == nil {
		_, err = provisioning.Run("", "systemctl", "restart", "neodse-agent.service")
	}
	return err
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
	fmt.Fprintf(tty, "Controller %s\nValid %s through %s\nCertificate SHA-256 %s\nCompare this fingerprint with the controller invitation.\n", cfg.Transport.URL, cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339), device.Fingerprint(cert.Raw))
	answer, err := provisioning.ReadPassphrase(ctx, tty, tty, "Trust this certificate? Type yes: ", 8)
	if err != nil || string(answer) != "yes" {
		return errors.New("certificate trust declined")
	}
	cfg.Agent.PinnedCertificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	return nil
}

func redeemInvitation(ctx context.Context, client *http.Client, cfg config.Agent, token []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.TrimRight(cfg.Transport.URL, "/")+"/v2/enroll/"+cfg.Agent.ID, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(64)
	if err = ws.Write(ctx, websocket.MessageText, token); err != nil {
		return err
	}
	_, reply, err := ws.Read(ctx)
	if err != nil {
		return fmt.Errorf("enrollment reply unavailable; start the agent to recover a committed enrollment: %w", err)
	}
	if string(reply) != "enrolled" {
		return errors.New("invitation rejected")
	}
	return nil
}
