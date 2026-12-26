// File purpose: Verifies strict parsing, secure file checks, defaults, and listener validation.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// writeConfig creates a securely permissioned configuration fixture.
func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRepositoryYAMLParses verifies repository yaml parses.
func TestRepositoryYAMLParses(t *testing.T) {
	patterns := []string{
		filepath.Join("..", "..", ".github", "workflows", "*.yml"),
		filepath.Join("..", "..", "packaging", "*.yaml"),
	}
	for _, pattern := range patterns {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var document yaml.Node
			if err := yaml.Unmarshal(contents, &document); err != nil {
				t.Errorf("%s is invalid YAML: %v", path, err)
			}
		}
	}
}

// FuzzStrictYAMLDecode exercises strict yaml decode with generated inputs.
func FuzzStrictYAMLDecode(f *testing.F) {
	f.Add("agent:\n  id: display-01\n")
	f.Add("unknown: true\n")
	f.Add("---\nserver: {}\n---\nserver: {}\n")
	f.Fuzz(func(t *testing.T, input string) {
		var destination Agent
		_ = DecodeYAML([]byte(input), &destination)
	})
}

// TestLoadAgentRejectsUnknownField verifies load agent rejects unknown field.
func TestLoadAgentRejectsUnknownField(t *testing.T) {
	path := writeConfig(t, `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
  unexpected: true
transport:
  url: wss://127.0.0.1:8081
`)
	if _, err := LoadAgent(path); err == nil {
		t.Fatal("unknown configuration field was accepted")
	}
}

// TestLoadAgentRejectsTransportCredentials verifies load agent rejects transport credentials.
func TestLoadAgentRejectsTransportCredentials(t *testing.T) {
	path := writeConfig(t, `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
transport:
  url: wss://user:password@127.0.0.1:8081
`)
	if _, err := LoadAgent(path); err == nil || !strings.Contains(err.Error(), "wss://") {
		t.Fatalf("embedded transport credentials error = %v, want transport.url rejection", err)
	}
}

// TestLoadAgentLogLevel verifies load agent log level.
func TestLoadAgentLogLevel(t *testing.T) {
	base := `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
transport:
  url: wss://127.0.0.1:8081
`

	cfg, err := LoadAgent(writeConfig(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agent.LogLevel != "info" {
		t.Fatalf("default agent log level = %q, want info", cfg.Agent.LogLevel)
	}

	invalid := strings.Replace(base, "  tls_cert:", "  log_level: trace\n  tls_cert:", 1)
	if _, err := LoadAgent(writeConfig(t, invalid)); err == nil {
		t.Fatal("unsupported agent log level was accepted")
	}
}

// TestLoadAgentValidationMatrix verifies load agent validation matrix.
func TestLoadAgentValidationMatrix(t *testing.T) {
	base := `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
  ui_socket: /run/neodse/ui.sock
transport:
  url: wss://127.0.0.1:8081
`
	tests := map[string]string{
		"valid":         base,
		"friendly name": strings.Replace(base, "  tls_cert:", "  friendly_name: Label\n  tls_cert:", 1),
		"identifier":    strings.Replace(base, "  tls_cert:", "  id: display-01\n  tls_cert:", 1),

		"missing identity key":          strings.Replace(base, "tls_key: /agent.key", "", 1),
		"missing identity certificate":  strings.Replace(base, "tls_cert: /agent.crt", "", 1),
		"relative identity key":         strings.Replace(base, "/agent.key", "agent.key", 1),
		"same certificate and key path": strings.Replace(base, "/agent.key", "/agent.crt", 1),
		"UI path":                       strings.Replace(base, "/run/neodse/ui.sock", "relative.sock", 1),
		"UI oversized path":             strings.Replace(base, "/run/neodse/ui.sock", "/run/neodse/"+strings.Repeat("s", 97), 1),

		"sound path":      base + "sound:\n  info: /a.wav\n",
		"serial settings": base + "serial:\n  enabled: true\n",
	}
	for name, contents := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := LoadAgent(writeConfig(t, contents))
			if name == "valid" && err != nil {
				t.Fatal(err)
			}
			if name != "valid" && err == nil {
				t.Fatal("invalid agent configuration was accepted")
			}
		})
	}
}

// TestAgentSerialBaudRateBounds enforces the supported peripheral link speeds.
func TestAgentSerialBaudRateBounds(t *testing.T) {
	base := Agent{
		Agent:     AgentSettings{ID: "display-01", TLSCert: "/agent.crt", TLSKey: "/agent.key"},
		Transport: Endpoint{URL: "wss://127.0.0.1:8081"},

		CEC:    CECSettings{Device: "/dev/cec0"},
		Serial: SerialSettings{Enabled: true, Port: "/dev/ttyUSB0", ResponseTimeoutMS: 1000},
	}
	for _, test := range []struct {
		rate  int
		valid bool
	}{{1, true}, {9600, true}, {115200, true}, {0, false}, {-1, false}, {115201, false}} {
		base.Serial.Baudrate = test.rate
		if _, err := ValidateAgent(base); (err == nil) != test.valid {
			t.Fatalf("baud rate %d: valid=%t error=%v", test.rate, test.valid, err)
		}
	}
}

// TestLoadAgentCECDefaultsAndValidation covers default CEC behavior and rejected overrides.
func TestLoadAgentCECDefaultsAndValidation(t *testing.T) {
	base := `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
transport:
  url: wss://127.0.0.1:8081
`
	cfg, err := LoadAgent(writeConfig(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CEC.Enabled || cfg.CEC.Device != "/dev/cec0" {
		t.Fatalf("CEC defaults=%+v", cfg.CEC)
	}
	for name, section := range map[string]string{
		"device":          "cec:\n  device: /dev/video0\n",
		"logical address": "cec:\n  logical_address: 0\n",
		"audio address":   "cec:\n  audio_address: 5\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, loadErr := LoadAgent(writeConfig(t, base+section)); loadErr == nil {
				t.Fatal("invalid CEC configuration was accepted")
			}
		})
	}
}

// TestLoadServerDefaults verifies default logging and the plaintext storage opt-in.
func TestLoadServerDefaults(t *testing.T) {
	key := strings.Repeat("cd", 32)
	authSettings := "authentication:\n  totp_key: " + key + "\n"
	base := authSettings + `
server:
  api_listen: "127.0.0.1:9000"
  tls_cert: /tmp/server.crt
  tls_key: /tmp/server.key
  proxy_internal_psk: "` + strings.Repeat("ab", 32) + `"
  agent_tls_cert: /tmp/agent-listener.crt
  agent_tls_key: /tmp/agent-listener.key
  agent_listen: 0.0.0.0:8443
  agent_url: wss://127.0.0.1:8081
`

	cfg, err := LoadServer(writeConfig(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.PlaintextDatabase {
		t.Fatal("new controller configuration must default to plaintext")
	}
	if cfg.Authentication.IdleMinutes != 30 || cfg.Authentication.MaxMinutes != 480 || cfg.Authentication.LDAP.Enabled {
		t.Fatal("unexpected authentication defaults")
	}
	if cfg.Authentication.RequireTOTP || cfg.Authentication.TOTPKey != key {
		t.Fatal("TOTP should default to optional enrollment")
	}
	withAuth := func(settings string) string {
		return strings.Replace(base, authSettings, "authentication:\n  "+settings+"\n", 1)
	}
	if enrolled, err := LoadServer(writeConfig(t, withAuth("totp_key: "+key+"\n  require_totp: true"))); err != nil || !enrolled.Authentication.RequireTOTP {
		t.Fatal("valid TOTP policy rejected", err)
	}
	for _, invalid := range []string{
		strings.TrimPrefix(base, authSettings),
		withAuth("require_totp: false"),
		withAuth("require_totp: true"),
		withAuth("totp_key: invalid"),
		withAuth("totp_key: " + strings.Repeat("ab", 32)),
		withAuth("totp_key: " + strings.Repeat("0", 64)),
	} {
		if _, err := LoadServer(writeConfig(t, invalid)); err == nil || !strings.Contains(err.Error(), "authentication.totp_key") {
			t.Fatal("missing or invalid TOTP key was not rejected", err)
		}
	}
	for _, settings := range []string{"idle_minutes: -1", "max_minutes: 1", "max_minutes: 1441", "ldap: {unknown: true}"} {
		if _, err := LoadServer(writeConfig(t, withAuth("totp_key: "+key+"\n  "+settings))); err == nil {
			t.Fatal("accepted invalid authentication settings", settings)
		}
	}
	if limits := cfg.Server.ContentLimits; limits.MaxConnections != DefaultProxyConnections || limits.MaxAgentConnections != DefaultProxyAgentConnections {
		t.Fatalf("unexpected default content limits: %+v", limits)
	}
	raised, err := LoadServer(writeConfig(t, base+"  content_limits:\n    max_connections: 4096\n    max_agent_connections: 64\n"))
	if err != nil || raised.Server.ContentLimits != (ConnectionLimits{MaxConnections: 4096, MaxAgentConnections: 64}) {
		t.Fatalf("configured content limits: %+v, %v", raised.Server.ContentLimits, err)
	}
	if _, err := LoadServer(writeConfig(t, base+"  content_limits:\n    max_connections: 4\n    max_agent_connections: 5\n")); err == nil {
		t.Fatal("accepted per-agent content limit above the fleet limit")
	}
	plaintext, err := LoadServer(writeConfig(t, base+"  plaintext_database: true\n"))
	if err != nil || !plaintext.Server.PlaintextDatabase {
		t.Fatalf("explicit plaintext setting: %v", err)
	}
	if cfg.Server.LogLevel != "info" {
		t.Fatalf("default server log level = %q, want info", cfg.Server.LogLevel)
	}

	for _, invalid := range []string{
		strings.Replace(base, "  agent_tls_cert: /tmp/agent-listener.crt", "", 1),
		strings.Replace(base, "/tmp/agent-listener.key", "/tmp/server.key", 1),
		strings.Replace(base, "/tmp/agent-listener.crt", "relative.crt", 1),
	} {
		if _, err := LoadServer(writeConfig(t, invalid)); err == nil {
			t.Fatal("accepted missing, shared or relative listener credential path")
		}
	}

	invalid := strings.Replace(base, "  api_listen:", "  log_level: trace\n  api_listen:", 1)
	if _, err := LoadServer(writeConfig(t, invalid)); err == nil {
		t.Fatal("unsupported server log level was accepted")
	}
}

// TestLoadProxyLogLevel verifies load proxy log level.
func TestLoadProxyLogLevel(t *testing.T) {
	base := `
proxy:
  listen: "127.0.0.1:3128"
  backend_url: "https://127.0.0.1:9000"
  internal_psk: "` + strings.Repeat("ab", 32) + `"
`

	cfg, err := LoadProxy(writeConfig(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxy.LogLevel != "info" {
		t.Fatalf("default proxy log level = %q, want info", cfg.Proxy.LogLevel)
	}
	for _, level := range []string{"info", "verbose", "debug"} {
		t.Run(level, func(t *testing.T) {
			explicit := strings.Replace(base, "  listen:", "  log_level: "+level+"\n  listen:", 1)
			loaded, loadErr := LoadProxy(writeConfig(t, explicit))
			if loadErr != nil || loaded.Proxy.LogLevel != level {
				t.Fatalf("proxy log level = %q error=%v, want %q", loaded.Proxy.LogLevel, loadErr, level)
			}
		})
	}

	invalid := strings.Replace(base, "  listen:", "  log_level: trace\n  listen:", 1)
	if _, err := LoadProxy(writeConfig(t, invalid)); err == nil {
		t.Fatal("unsupported proxy log level was accepted")
	}
}

// TestLoadRejectsConfigurationSymlink verifies load rejects configuration symlink.
func TestLoadRejectsConfigurationSymlink(t *testing.T) {
	target := writeConfig(t, "proxy:\n  listen: 127.0.0.1:3128\n")
	link := filepath.Join(t.TempDir(), "proxy.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProxy(link); err == nil {
		t.Fatal("configuration symlink was accepted")
	}
}

// TestLoadRejectsMultipleDocuments verifies load rejects multiple documents.
func TestLoadRejectsMultipleDocuments(t *testing.T) {
	path := writeConfig(t, `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
transport:
  url: wss://127.0.0.1:8081
---
agent:
  id: substituted
`)
	if _, err := LoadAgent(path); err == nil {
		t.Fatal("multiple YAML documents were accepted")
	}
}

// TestAgentRejectsUnknownProxyEnabledSetting verifies strict rejection of an unknown proxy field.
func TestAgentRejectsUnknownProxyEnabledSetting(t *testing.T) {
	path := writeConfig(t, `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
transport:
  url: wss://127.0.0.1:8081
proxy:
  enabled: false
  url: http://127.0.0.1:3128
`)
	if _, err := LoadAgent(path); err == nil {
		t.Fatal("unknown proxy.enabled field was accepted")
	}
}

// TestProxyRejectsWildcardListener verifies proxy rejects wildcard listener.
func TestProxyRejectsWildcardListener(t *testing.T) {
	path := writeConfig(t, `
proxy:
  listen: 0.0.0.0:3128
  backend_url: https://127.0.0.1:9000
  internal_psk: "`+strings.Repeat("ab", 32)+`"
`)
	if _, err := LoadProxy(path); err == nil {
		t.Fatal("wildcard proxy listener was accepted")
	}
}

// TestAgentTransportRejectsBasePathAndMissingPort verifies agent transport rejects base path and missing port.
func TestAgentTransportRejectsBasePathAndMissingPort(t *testing.T) {
	base := `
agent:
  tls_cert: /agent.crt
  tls_key: /agent.key
transport:
  url: %s
`
	if _, err := LoadAgent(writeConfig(t, fmt.Sprintf(base, "wss://127.0.0.1:8081"))); err != nil {
		t.Fatalf("valid transport fixture: %v", err)
	}
	for _, transportURL := range []string{"wss://127.0.0.1", "wss://127.0.0.1:8081/base", "ws://[fd00::1]:8081"} {
		if _, err := LoadAgent(writeConfig(t, fmt.Sprintf(base, transportURL))); err == nil {
			t.Fatalf("invalid transport URL %q was accepted", transportURL)
		}
	}
}

// TestLoadProxyValidationMatrix verifies load proxy validation matrix.
func TestLoadProxyValidationMatrix(t *testing.T) {
	base := `
proxy:
  listen: %q
  backend_url: %q
  internal_psk: %q
  tls_ca: %q
  authorized_networks: %s
`
	validPSK := strings.Repeat("ab", 32)
	tests := []struct {
		name, listen, backend, psk, tlsCA, networks string
		valid                                       bool
	}{
		{name: "deny-all default", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: validPSK, networks: "[]", valid: true},
		{name: "private", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: validPSK, tlsCA: "/etc/neodse/ca.crt", networks: "[10.20.0.0/16]", valid: true},
		{name: "public", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: validPSK, networks: "[8.8.8.0/24]", valid: true},
		{name: "all IPv4", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: validPSK, networks: "[0.0.0.0/0]", valid: true},
		{name: "listen", listen: "invalid", backend: "https://127.0.0.1:9000", psk: validPSK, networks: "[]"},
		{name: "public address", listen: "203.0.113.10:3128", backend: "https://127.0.0.1:9000", psk: validPSK, networks: "[]"},
		{name: "backend scheme", listen: "127.0.0.1:3128", backend: "http://127.0.0.1:9000", psk: validPSK, networks: "[]"},
		{name: "backend credentials", listen: "127.0.0.1:3128", backend: "https://user@127.0.0.1:9000", psk: validPSK, networks: "[]"},
		{name: "IPv6 backend", listen: "127.0.0.1:3128", backend: "https://[::1]:9000", psk: validPSK, networks: "[]"},
		{name: "TLS CA", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: validPSK, tlsCA: "relative", networks: "[]"},
		{name: "PSK", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: "invalid", networks: "[]"},
		{name: "CIDR", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: validPSK, networks: "[invalid]"},
		{name: "IPv6 CIDR", listen: "127.0.0.1:3128", backend: "https://127.0.0.1:9000", psk: validPSK, networks: "[fd00::/8]"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			loaded, err := LoadProxy(writeConfig(t, fmt.Sprintf(base, test.listen, test.backend, test.psk, test.tlsCA, test.networks)))
			if (err == nil) != test.valid {
				t.Fatalf("LoadProxy() error = %v, valid = %t", err, test.valid)
			}
			if test.name == "deny-all default" && len(loaded.Proxy.AuthorizedNetworks) != 0 {
				t.Fatalf("default authorized networks = %v, want empty", loaded.Proxy.AuthorizedNetworks)
			}
		})
	}
}

// TestLoadProxyCapacity applies documented defaults and rejects capacity that
// would admit no traffic or let one display exceed the fleet-wide limit.
func TestLoadProxyCapacity(t *testing.T) {
	base := "proxy:\n  listen: 127.0.0.1:3128\n  backend_url: https://127.0.0.1:9000\n  internal_psk: " + strings.Repeat("ab", 32) + "\n"
	for _, test := range []struct {
		name, settings string
		global, agent  int
		valid          bool
	}{
		{name: "defaults", global: DefaultProxyConnections, agent: DefaultProxyAgentConnections, valid: true},
		{name: "explicit zero defaults", settings: "  max_connections: 0\n  max_agent_connections: 0\n", global: DefaultProxyConnections, agent: DefaultProxyAgentConnections, valid: true},
		{name: "configured", settings: "  max_connections: 4096\n  max_agent_connections: 64\n", global: 4096, agent: 64, valid: true},
		{name: "equal limits", settings: "  max_connections: 8\n  max_agent_connections: 8\n", global: 8, agent: 8, valid: true},
		{name: "negative global", settings: "  max_connections: -1\n"},
		{name: "global too large", settings: fmt.Sprintf("  max_connections: %d\n", MaxProxyConnections+1)},
		{name: "negative agent", settings: "  max_agent_connections: -1\n"},
		{name: "agent too large", settings: fmt.Sprintf("  max_connections: %d\n  max_agent_connections: %d\n", MaxProxyConnections, MaxProxyAgentConnections+1)},
		{name: "agent above global", settings: "  max_connections: 8\n  max_agent_connections: 9\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			loaded, err := LoadProxy(writeConfig(t, base+test.settings))
			if (err == nil) != test.valid {
				t.Fatalf("LoadProxy() error = %v, valid = %t", err, test.valid)
			}
			if test.valid && (loaded.Proxy.MaxConnections != test.global || loaded.Proxy.MaxAgentConnections != test.agent) {
				t.Fatalf("capacity = %d/%d, want %d/%d", loaded.Proxy.MaxConnections, loaded.Proxy.MaxAgentConnections, test.global, test.agent)
			}
		})
	}
}

// TestLoadServerRejectsInvalidRetentionPathsAndCredentials verifies load server rejects invalid retention paths and credentials.
func TestLoadServerRejectsInvalidRetentionPathsAndCredentials(t *testing.T) {
	base := `
authentication:
  totp_key: "` + strings.Repeat("cd", 32) + `"
server:
  api_listen: "127.0.0.1:9000"
  tls_cert: %q
  tls_key: %q
  database: %q
  proxy_internal_psk: %q
  agent_tls_cert: /tmp/agent-listener.crt
  agent_tls_key: /tmp/agent-listener.key
  agent_listen: 0.0.0.0:8443
  agent_url: %q
  event_retention_days: %d
`
	validPSK := strings.Repeat("ab", 32)
	tests := []struct {
		name, cert, key, database, proxyPSK, agentURL string
		retention                                     int
		valid                                         bool
	}{
		{name: "valid", cert: "/cert", key: "/key", database: "/database", proxyPSK: validPSK, agentURL: "wss://127.0.0.1:8081", retention: 30, valid: true},
		{name: "retention", cert: "/cert", key: "/key", database: "/database", proxyPSK: validPSK, agentURL: "wss://127.0.0.1:8081", retention: 3651},
		{name: "certificate", cert: "relative", key: "/key", database: "/database", proxyPSK: validPSK, agentURL: "wss://127.0.0.1:8081", retention: 30},
		{name: "agent URL", cert: "/cert", key: "/key", database: "/database", proxyPSK: validPSK, agentURL: "ws://127.0.0.1:8081", retention: 30},
		{name: "normalized path", cert: "/etc/../tmp/cert", key: "/key", database: "/database", proxyPSK: validPSK, agentURL: "wss://127.0.0.1:8081", retention: 30},
		{name: "proxy PSK", cert: "/cert", key: "/key", database: "/database", proxyPSK: "invalid", agentURL: "wss://127.0.0.1:8081", retention: 30},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			contents := fmt.Sprintf(base, test.cert, test.key, test.database, test.proxyPSK, test.agentURL, test.retention)
			_, err := LoadServer(writeConfig(t, contents))
			if (err == nil) != test.valid {
				t.Fatalf("LoadServer() error = %v, valid = %t", err, test.valid)
			}
		})
	}
}

// TestLoadRejectsFIFOWithoutWriter ensures file-type validation cannot hang startup.
func TestLoadRejectsFIFOWithoutWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { var cfg Agent; done <- load(path, &cfg) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("FIFO error = %v", err)
		}
	case <-time.After(time.Second):
		// Release a blocked reader so a regression does not leak a worker.
		fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = syscall.Close(fd)
		}
		t.Fatal("configuration load blocked opening a FIFO")
	}
}

// TestHTTPSBackendPorts rejects unusable endpoints before service startup.
func TestHTTPSBackendPorts(t *testing.T) {
	for _, value := range []string{"https://:9000", "https://127.0.0.1:", "https://127.0.0.1:0", "https://127.0.0.1:65536"} {
		if err := validateHTTPSURL(value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
	for _, value := range []string{"https://127.0.0.1", "https://127.0.0.1:443", "https://controller.example:65535"} {
		if err := validateHTTPSURL(value); err != nil {
			t.Errorf("rejected %q: %v", value, err)
		}
	}
}

func FuzzWSSOrigin(f *testing.F) {
	for _, seed := range []string{"wss://example.test:8443", "ws://localhost:8081", "wss://[::1]:8443", "wss://user@example.test:443/x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := WSSOrigin(s)
		if err == nil && (u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || u.Port() == "") {
			t.Fatal("invalid origin accepted")
		}
	})
}

func TestListenerFamilies(t *testing.T) {
	for address, want := range map[string]string{
		"0.0.0.0:8443": "tcp4", "192.0.2.10:8443": "tcp4",
		"[::]:8443": "tcp6", "[2001:db8::1]:8443": "tcp6",
		"[::ffff:192.0.2.10]:8443": "", ":8443": "", "example.org:8443": "", "[::1]:0": "",
	} {
		if got, err := AgentNetwork(address); got != want || (err != nil) != (want == "") {
			t.Errorf("%s: %q, %v", address, got, err)
		}
	}
	if _, err := privateAddrPort("[::1]:9000"); err == nil {
		t.Error("management must remain IPv4-only")
	}
}

// TestLocalEgressConfiguration requires an explicit, usable display-side policy.
func TestLocalEgressConfiguration(t *testing.T) {
	const base = "transport:\n  url: wss://controller.test:8443\n"
	for _, extra := range []string{"", "local_egress: {enabled: false}", "local_egress: {authorized_networks: [10.0.0.0/8]}"} {
		cfg, err := LoadAgent(writeConfig(t, base+extra))
		if err != nil || cfg.LocalEgress.Enabled {
			t.Fatalf("unexpected local egress for %q: %v", extra, err)
		}
	}
	for _, extra := range []string{
		"enabled: true", "enabled: true, authorized_networks: []",
		"enabled: invalid", "authorized_networks: [10.0.0.1/24]",
		"authorized_networks: [::/0]", "authorized_networks: [oops]", "fallback: true",
	} {
		if _, err := LoadAgent(writeConfig(t, base+"local_egress: {"+extra+"}")); err == nil {
			t.Errorf("accepted %q", extra)
		}
	}
	cfg, err := LoadAgent(writeConfig(t, base+"local_egress: {enabled: true, authorized_networks: [10.0.0.0/24]}"))
	if err != nil {
		t.Fatal(err)
	}
	// Local trust renewal rewrites the bootstrap file using YAML.
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := LoadAgent(writeConfig(t, string(data)))
	if err != nil || !saved.LocalEgress.Enabled || len(saved.LocalEgress.AuthorizedNetworks) != 1 || saved.LocalEgress.AuthorizedNetworks[0].String() != "10.0.0.0/24" {
		t.Fatalf("local policy lost on rewrite: %v", err)
	}
}
