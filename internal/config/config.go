// File purpose: Defines named YAML schemas and security validation for every NeoDSE service.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package config owns strict configuration schemas and validation for all services.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/regularfile"
	"go.yaml.in/yaml/v3"
)

// Default configuration, state and runtime locations of the packaged services.
const (
	DefaultAgentPath  = "/etc/neodse/agent.yaml"
	DefaultServerPath = "/etc/neodse/server.yaml"

	DefaultProxyPath  = "/etc/neodse/proxy.yaml"
	DefaultStateDir   = "/var/lib/neodse"
	DefaultRuntimeDir = "/run/neodse"
)

var (
	cecDevicePattern = regexp.MustCompile(`^/dev/cec[0-9]+$`)
)

// Agent is the complete display-agent configuration.
type Agent struct {
	Agent       AgentSettings       `yaml:"agent"`
	Transport   Endpoint            `yaml:"transport"`
	LocalEgress LocalEgressSettings `yaml:"local_egress,omitempty"`

	Serial SerialSettings `yaml:"-"`
	CEC    CECSettings    `yaml:"-"`
}

// LocalEgressSettings belongs only to the display's trusted bootstrap file.
type LocalEgressSettings struct {
	Enabled            bool           `yaml:"enabled"`
	AuthorizedNetworks []netip.Prefix `yaml:"authorized_networks"`
}

// AgentSettings identifies an agent and its local security-sensitive endpoints.
type AgentSettings struct {
	ID                string `yaml:"-"` // Resolved from the controller by proof of key possession.
	FriendlyName      string `yaml:"-"`
	TLSCert           string `yaml:"tls_cert,omitempty"`
	TLSKey            string `yaml:"tls_key,omitempty"`
	CAFile            string `yaml:"ca_file,omitempty"`
	PinnedCertificate string `yaml:"pinned_certificate,omitempty"`

	UISocket string `yaml:"ui_socket,omitempty"`
	LogLevel string `yaml:"-"`
}

// Endpoint identifies a service reached by the agent.
type Endpoint struct {
	URL string `yaml:"url"`
}

// SerialSettings configures the optional structured serial peripheral adapter.
type SerialSettings struct {
	Enabled           bool   `yaml:"enabled"`
	Port              string `yaml:"port"`
	Baudrate          int    `yaml:"baudrate"`
	ResponseTimeoutMS int    `yaml:"response_timeout_ms"`
}

// MaxSerialBaudRate limits peripheral command links to 115,200 baud.
const MaxSerialBaudRate = 115200

// CECSettings configures the HDMI-CEC target connected to this agent.
type CECSettings struct {
	Enabled bool   `yaml:"enabled"`
	Device  string `yaml:"device"`
}

// Server is the complete control-server configuration.
type Server struct {
	Authentication Authentication `yaml:"authentication"`
	Server         ServerSettings `yaml:"server"`
}

// Authentication configures dashboard providers, second factors and session lifetimes.
type Authentication struct {
	TOTPKey      string `yaml:"totp_key"`
	RequireTOTP  bool   `yaml:"require_totp,omitempty"`
	DisableLocal bool   `yaml:"disable_local,omitempty"`
	LDAP         LDAP   `yaml:"ldap,omitempty"`
	IdleMinutes  int    `yaml:"idle_minutes,omitempty"`
	MaxMinutes   int    `yaml:"max_minutes,omitempty"`
}

type LDAP struct {
	Enabled          bool        `yaml:"enabled"`
	Type             string      `yaml:"type"`
	URL              string      `yaml:"url"`
	CAFile           string      `yaml:"ca_file,omitempty"`
	BindDN           string      `yaml:"bind_dn"`
	BindPasswordFile string      `yaml:"bind_password_file"`
	UserBaseDN       string      `yaml:"user_base_dn"`
	MemberAttribute  string      `yaml:"member_attribute,omitempty"`
	Groups           []LDAPGroup `yaml:"groups"`
}

type LDAPGroup struct {
	DN              string              `yaml:"dn"`
	Nested          bool                `yaml:"nested,omitempty"`
	ControllerAdmin bool                `yaml:"controller_admin,omitempty"`
	Tenants         map[string][]string `yaml:"tenants,omitempty"`
}

// ServerSettings contains controller listeners, secrets, storage, and retention policy.
type ServerSettings struct {
	DisablePairing    bool             `yaml:"disable_pairing,omitempty"`
	ContentProxy      string           `yaml:"content_proxy,omitempty"`
	ContentLimits     ConnectionLimits `yaml:"content_limits,omitempty"`
	AgentListen       string           `yaml:"agent_listen"`
	AgentTLSCert      string           `yaml:"agent_tls_cert"`
	AgentTLSKey       string           `yaml:"agent_tls_key"`
	AgentURL          string           `yaml:"agent_url"`
	APIListen         string           `yaml:"api_listen"`
	TLSCert           string           `yaml:"tls_cert"`
	TLSKey            string           `yaml:"tls_key"`
	ProxyInternalPSK  string           `yaml:"proxy_internal_psk"`
	LogLevel          string           `yaml:"log_level"`
	Database          string           `yaml:"database"`
	PlaintextDatabase bool             `yaml:"plaintext_database"`

	EventRetentionDays int `yaml:"event_retention_days"`
}

// Proxy is the complete explicit-proxy configuration.
type Proxy struct {
	Proxy ProxySettings `yaml:"proxy"`
}

// ProxySettings contains private egress listener, backend authentication, and network policy.
type ProxySettings struct {
	Listen             string   `yaml:"listen"`
	BackendURL         string   `yaml:"backend_url"`
	InternalPSK        string   `yaml:"internal_psk"`
	TLSCA              string   `yaml:"tls_ca"`
	AuthorizedNetworks []string `yaml:"authorized_networks"`
	ConnectionLimits   `yaml:",inline"`
	LogLevel           string `yaml:"log_level"`
}

// ConnectionLimits bounds content traffic at the WSS and explicit proxy listeners.
type ConnectionLimits struct {
	MaxConnections      int `yaml:"max_connections"`
	MaxAgentConnections int `yaml:"max_agent_connections"`
}

// Proxy capacity bounds concurrent requests and CONNECT tunnels. A tunnel holds
// its slot for its whole lifetime, so the fleet-wide limit must cover every
// display's open page connections and WebSockets.
const (
	DefaultProxyConnections      = 2048
	MaxProxyConnections          = 65536
	DefaultProxyAgentConnections = 32
	MaxProxyAgentConnections     = 1024
)

// AgentIdentityPaths places the certificate and private key beside the agent configuration.
func AgentIdentityPaths(configPath string) (string, string) {
	stem, ok := strings.CutSuffix(configPath, ".yaml")
	if !ok {
		stem = configPath + ".agent"
	}
	return stem + ".crt", stem + ".key"
}

// LoadAgent strictly decodes and validates an agent configuration file.
func LoadAgent(path string) (Agent, error) {
	cfg := Agent{CEC: CECSettings{Device: "/dev/cec0"}}
	if err := load(path, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Agent.TLSCert == "" && cfg.Agent.TLSKey == "" {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return cfg, err
		}
		cfg.Agent.TLSCert, cfg.Agent.TLSKey = AgentIdentityPaths(absolute)
	}
	return ValidateAgent(cfg)
}

// ValidateAgent checks the complete in-memory configuration before provisioning publishes it.
func ValidateAgent(cfg Agent) (Agent, error) {
	cfg.Agent.FriendlyName = strings.TrimSpace(cfg.Agent.FriendlyName)
	if !identity.ValidFriendlyName(cfg.Agent.FriendlyName) {
		return cfg, errors.New("agent.friendly_name must be valid UTF-8, at most 32 characters, and contain no NUL")
	}
	if err := normalizeLogLevel("agent.log_level", &cfg.Agent.LogLevel); err != nil {
		return cfg, err
	}
	if !cecDevicePattern.MatchString(cfg.CEC.Device) {
		return cfg, errors.New("cec.device must be an explicit /dev/cecN path")
	}
	if cfg.Agent.UISocket == "" {
		cfg.Agent.UISocket = pathpkg.Join(DefaultRuntimeDir, "ui.sock")
	}
	if !isAbsoluteLinuxPath(cfg.Agent.UISocket) || len(cfg.Agent.UISocket) >= 108 {
		return cfg, errors.New("agent.ui_socket must be an absolute path shorter than 108 bytes")
	}

	if _, err := WSSOrigin(cfg.Transport.URL); err != nil {
		return cfg, err
	}
	if cfg.LocalEgress.Enabled && len(cfg.LocalEgress.AuthorizedNetworks) == 0 {
		return cfg, errors.New("local_egress.enabled requires local_egress.authorized_networks")
	}
	for _, prefix := range cfg.LocalEgress.AuthorizedNetworks {
		if !prefix.Addr().Is4() || prefix != prefix.Masked() {
			return cfg, errors.New("local_egress.authorized_networks requires IPv4 CIDRs with no host bits set")
		}
	}
	if !isAbsoluteLinuxPath(cfg.Agent.TLSCert) || !isAbsoluteLinuxPath(cfg.Agent.TLSKey) || cfg.Agent.TLSCert == cfg.Agent.TLSKey {
		return cfg, errors.New("agent.tls_cert and agent.tls_key require distinct absolute paths")
	}
	if cfg.Agent.CAFile != "" && !isAbsoluteLinuxPath(cfg.Agent.CAFile) {
		return cfg, errors.New("agent.ca_file must be an absolute path")
	}
	if cfg.Agent.CAFile != "" && cfg.Agent.PinnedCertificate != "" {
		return cfg, errors.New("configure one source of controller trust")
	}
	if cfg.Serial.Enabled && (strings.TrimSpace(cfg.Serial.Port) == "" || cfg.Serial.Baudrate <= 0 || cfg.Serial.Baudrate > MaxSerialBaudRate) {
		return cfg, fmt.Errorf("serial.port and serial.baudrate from 1 to %d are required when serial is enabled", MaxSerialBaudRate)
	}
	if cfg.Serial.Enabled && !isAbsoluteLinuxPath(cfg.Serial.Port) {
		return cfg, errors.New("serial.port must be an absolute path")
	}
	if cfg.Serial.Enabled && (cfg.Serial.ResponseTimeoutMS < 100 || cfg.Serial.ResponseTimeoutMS > 60000) {
		return cfg, errors.New("serial.response_timeout_ms must be 100-60000 when serial is enabled")
	}
	return cfg, nil
}

// SetDefaults applies optional settings shared by bootstrap, the loader and test servers.
func (cfg *Server) SetDefaults() {
	if cfg.Authentication.IdleMinutes == 0 {
		cfg.Authentication.IdleMinutes = 30
	}
	if cfg.Authentication.MaxMinutes == 0 {
		cfg.Authentication.MaxMinutes = 480
	}
	if cfg.Server.EventRetentionDays == 0 {
		cfg.Server.EventRetentionDays = 30
	}
	if cfg.Server.ContentProxy == "" {
		cfg.Server.ContentProxy = "127.0.0.1:3128"
	}
}

// AgentNetwork binds the WebSocket listener to exactly one configured family.
// In particular an IPv4 wildcard must not open a second route over IPv6.
func AgentNetwork(address string) (string, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || endpoint.Port() == 0 || endpoint.Addr().Is4In6() {
		return "", errors.New("agent_listen requires a numeric IPv4 or IPv6 address and port")
	}
	if endpoint.Addr().Is4() {
		return "tcp4", nil
	}
	return "tcp6", nil
}

// LoadServer strictly decodes and validates a server configuration file.
func LoadServer(path string) (Server, error) {
	var cfg Server
	cfg.Server.PlaintextDatabase = true
	if err := load(path, &cfg); err != nil {
		return cfg, err
	}
	cfg.SetDefaults()
	a := &cfg.Authentication
	if _, err := keyderivation.ParsePSK(a.TOTPKey); err != nil || a.TOTPKey == strings.Repeat("0", 64) || strings.EqualFold(a.TOTPKey, cfg.Server.ProxyInternalPSK) {
		return Server{}, errors.New("authentication.totp_key must be an independent 32-byte random key encoded as 64 hex characters")
	}

	if a.IdleMinutes < 1 || a.MaxMinutes < a.IdleMinutes || a.MaxMinutes > 1440 {
		return cfg, errors.New("authentication requires 1 <= idle_minutes <= max_minutes <= 1440")
	}
	if err := normalizeLogLevel("server.log_level", &cfg.Server.LogLevel); err != nil {
		return cfg, err
	}
	if cfg.Server.Database == "" {
		cfg.Server.Database = pathpkg.Join(DefaultStateDir, "controller.db")
	}

	if cfg.Server.EventRetentionDays < 1 || cfg.Server.EventRetentionDays > 3650 {
		return cfg, errors.New("event retention is outside supported bounds")
	}
	if _, err := privateAddrPort(cfg.Server.APIListen); err != nil {
		return cfg, fmt.Errorf("server.api_listen: %w", err)
	}
	tlsPaths := []string{cfg.Server.TLSCert, cfg.Server.TLSKey, cfg.Server.AgentTLSCert, cfg.Server.AgentTLSKey}
	seen := make(map[string]bool, len(tlsPaths))
	for _, path := range tlsPaths {
		if !isAbsoluteLinuxPath(path) || seen[path] {
			return cfg, errors.New("server.tls_cert, tls_key, agent_tls_cert and agent_tls_key require four distinct absolute paths")
		}
		seen[path] = true
	}
	if !isAbsoluteLinuxPath(cfg.Server.Database) {
		return cfg, errors.New("server database path must be absolute")
	}

	if host, err := privateAddrPort(cfg.Server.ContentProxy); err != nil || !host.IsLoopback() {
		return cfg, errors.New("server.content_proxy requires a loopback IP and port")
	}
	if err := cfg.Server.ContentLimits.normalize("server.content_limits"); err != nil {
		return cfg, err
	}
	if _, err := WSSOrigin(cfg.Server.AgentURL); err != nil {
		return cfg, err
	}
	if _, err := AgentNetwork(cfg.Server.AgentListen); err != nil {
		return cfg, err
	}
	if _, err := keyderivation.ParsePSK(cfg.Server.ProxyInternalPSK); err != nil {
		return cfg, fmt.Errorf("server.proxy_internal_psk: %w", err)
	}
	return cfg, nil
}

// LoadProxy strictly decodes and validates a proxy configuration file.
func LoadProxy(path string) (Proxy, error) {
	var cfg Proxy
	if err := load(path, &cfg); err != nil {
		return cfg, err
	}
	if err := normalizeLogLevel("proxy.log_level", &cfg.Proxy.LogLevel); err != nil {
		return cfg, err
	}
	if addr, err := privateAddrPort(cfg.Proxy.Listen); err != nil || !addr.IsLoopback() {
		return cfg, errors.New("proxy.listen requires a loopback address and port")
	}
	if err := validateHTTPSURL(cfg.Proxy.BackendURL); err != nil {
		return cfg, fmt.Errorf("proxy.backend_url: %w", err)
	}
	if cfg.Proxy.TLSCA != "" && !isAbsoluteLinuxPath(cfg.Proxy.TLSCA) {
		return cfg, errors.New("proxy.tls_ca must be an absolute path")
	}
	if _, err := keyderivation.ParsePSK(cfg.Proxy.InternalPSK); err != nil {
		return cfg, fmt.Errorf("proxy.internal_psk: %w", err)
	}
	for _, value := range cfg.Proxy.AuthorizedNetworks {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return cfg, fmt.Errorf("proxy.authorized_networks contains invalid prefix %q: %w", value, err)
		}
		if !prefix.Addr().Is4() {
			return cfg, fmt.Errorf("proxy.authorized_networks contains non-IPv4 prefix %q", value)
		}
	}
	err := cfg.Proxy.ConnectionLimits.normalize("proxy")
	return cfg, err
}

func (limits *ConnectionLimits) normalize(section string) error {
	if limits.MaxConnections == 0 {
		limits.MaxConnections = DefaultProxyConnections
	}
	if limits.MaxAgentConnections == 0 {
		limits.MaxAgentConnections = DefaultProxyAgentConnections
	}
	if limits.MaxConnections < 1 || limits.MaxConnections > MaxProxyConnections {
		return fmt.Errorf("%s.max_connections must be 1-%d", section, MaxProxyConnections)
	}
	if limits.MaxAgentConnections < 1 || limits.MaxAgentConnections > MaxProxyAgentConnections ||
		limits.MaxAgentConnections > limits.MaxConnections {
		return fmt.Errorf("%s.max_agent_connections must be 1-%d and no greater than %s.max_connections", section, MaxProxyAgentConnections, section)
	}
	return nil
}

// load opens a regular trusted configuration file and strictly decodes one bounded YAML document.
func load(path string, destination any) error {
	contents, err := regularfile.Read(path, 1<<20, checkConfigPermissions)
	if err != nil {
		return fmt.Errorf("read configuration %q: %w", path, err)
	}
	if err := DecodeYAML(contents, destination); err != nil {
		return fmt.Errorf("decode configuration %q: %w", path, err)
	}
	return nil
}

func checkConfigPermissions(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("configuration ownership unavailable")
	}
	if stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid()) {
		return fmt.Errorf("unexpected owner uid %d", stat.Uid)
	}
	if os.Geteuid() != 0 && info.Mode().Perm()&0o040 != 0 && int64(stat.Gid) != int64(os.Getegid()) {
		return fmt.Errorf("unexpected group gid %d", stat.Gid)
	}
	if info.Mode().Perm()&0o027 != 0 {
		return fmt.Errorf("permissions %04o are too broad; expected 0640 or stricter", info.Mode().Perm())
	}
	return nil
}

// DecodeYAML strictly decodes one YAML document from already bounded bytes:
// unknown fields and further documents are errors.
func DecodeYAML(contents []byte, destination any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(contents))
	decoder.KnownFields(true)
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple YAML documents are forbidden")
		}
		return err
	}
	return nil
}

// normalizeLogLevel defaults an unset level to info and accepts only the
// levels that every service implements.
func normalizeLogLevel(field string, level *string) error {
	if *level == "" {
		*level = "info"
	}
	switch *level {
	case "info", "verbose", "debug":
		return nil
	default:
		return fmt.Errorf("%s must be info, verbose, or debug", field)
	}
}

// privateAddrPort checks the address and port shared by private listeners and peers.
func privateAddrPort(value string) (netip.Addr, error) {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil || endpoint.Port() == 0 {
		return netip.Addr{}, errors.New("expected an IP address and port from 1 to 65535")
	}
	address := endpoint.Addr()
	if !address.Is4() || (!address.IsPrivate() && !address.IsLoopback()) {
		return netip.Addr{}, errors.New("host must be a private or loopback IPv4 address")
	}
	return address, nil
}

// validateHTTPSURL requires an absolute HTTPS backend URL without embedded credentials.
func validateHTTPSURL(value string) error {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be an absolute HTTPS URL without embedded credentials")
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return errors.New("HTTPS port must be a number from 1 to 65535")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return errors.New("HTTPS URL contains an empty port")
	}
	if address, parseErr := netip.ParseAddr(u.Hostname()); parseErr == nil && !address.Is4() {
		return errors.New("IPv6 HTTPS hosts are unsupported")
	}
	return nil
}

// isAbsoluteLinuxPath rejects relative, non-normalized, and NUL-containing filesystem paths.
func isAbsoluteLinuxPath(value string) bool {
	return strings.HasPrefix(value, "/") && pathpkg.Clean(value) == value && !strings.ContainsRune(value, '\x00')
}

// WSSOrigin validates a credential-free controller origin with an explicit TCP port.
func WSSOrigin(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.ForceQuery || u.RawQuery != "" || strings.Contains(value, "#") {
		return nil, errors.New("expected wss://host:port without a path, credentials, query or fragment")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("WSS endpoint needs an explicit TCP port")
	}
	return u, nil
}

// ReadPrivateFile applies the configuration ownership and permission checks to a device identity.
func ReadPrivateFile(path string) ([]byte, error) {
	return regularfile.Read(path, 64<<10, checkConfigPermissions)
}
