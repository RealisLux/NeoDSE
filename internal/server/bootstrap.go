// File purpose: Bootstraps controller, proxy, TLS and the controller database with durable configuration writes.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/provisioning"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/RealisLux/NeoDSE/internal/storekey"
	"go.yaml.in/yaml/v3"
)

// bootstrapServer validates paths, generates secrets, and atomically writes initial service configuration.
func bootstrapServer(ctx context.Context, args []string) (err error) {
	options, err := parseBootstrapOptions(args)
	if err != nil {
		return err
	}
	if err := checkBootstrapTargets(options); err != nil {
		return err
	}
	var key, keyslot []byte
	if !options.plaintextDatabase {
		key, keyslot, err = newDatabaseKeyslot(ctx)
		if err != nil {
			return err
		}
		defer clear(key)
	}
	// Another administrator may have completed bootstrap while this command
	// waited for its passphrase. Serialize and recheck before changing files.
	if err := os.MkdirAll(filepath.Dir(options.configPath), 0o711); err != nil { // #nosec G301 -- EXC-SHARED-CONFIG-DIRECTORY: both service accounts need traversal.
		return err
	}
	lock, err := provisioning.LockDirectory(filepath.Dir(options.configPath))
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := checkBootstrapTargets(options); err != nil {
		return err
	}
	plan, err := buildBootstrapPlan(options)
	if err != nil {
		return err
	}
	defer clear(plan.keyPEM)
	defer clear(plan.agentKeyPEM)
	published, err := writeBootstrapPlan(options, plan)
	// Only undo files published by this attempt, and only before database creation commits.
	// Once the database exists an operator can recover with the printed setup code or recover-admin.
	defer func() {
		if err == nil {
			return
		}
		if _, statErr := os.Lstat(options.databasePath); !errors.Is(statErr, os.ErrNotExist) {
			return
		}
		for _, path := range published {
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	if err != nil {
		return err
	}
	return initializeBootstrapAuthority(ctx, options, plan.serverConfig, key, keyslot)
}

// newDatabaseKeyslot prompts before bootstrap makes any file changes.
func newDatabaseKeyslot(ctx context.Context) (key, keyslot []byte, err error) {
	fmt.Fprintln(os.Stderr, "> Choose the passphrase that unlocks the controller database after every restart.")
	fmt.Fprintln(os.Stderr, "> Store it safely: without it the database cannot be recovered.")
	passphrase, err := readNewDatabasePassphrase(ctx, os.Stdin, os.Stderr)
	if err != nil {
		return nil, nil, err
	}
	defer clear(passphrase)
	key = storekey.GenerateKey()
	keyslot, err = storekey.Seal(key, passphrase)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return key, keyslot, nil
}

type bootstrapOptions struct {
	plaintextDatabase bool
	configPath        string
	proxyPath         string
	agentListen       string
	endpoint          string
	adminName         string

	databasePath                string
	certPath                    string
	keyPath                     string
	agentCertPath, agentKeyPath string
}

type bootstrapPlan struct {
	serverConfig              config.Server
	proxyConfig               config.Proxy
	certPEM, keyPEM           []byte
	agentCertPEM, agentKeyPEM []byte
}

// parseBootstrapOptions validates privileged flags and derives the output paths.
func parseBootstrapOptions(args []string) (bootstrapOptions, error) {
	var options bootstrapOptions
	f := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	f.StringVar(&options.configPath, "config", config.DefaultServerPath, "controller configuration path")
	f.StringVar(&options.proxyPath, "proxy-config", config.DefaultProxyPath, "proxy configuration path")
	f.StringVar(&options.endpoint, "agent-url", "", "advertised wss://hostname:port")
	f.StringVar(&options.agentListen, "agent-listen", "0.0.0.0:8443", "agent listener IP address and TCP port")
	f.StringVar(&options.adminName, "admin-name", "initial-admin", "initial administrator account")
	encrypted := f.Bool("encrypt-database", false, "protect the database with a passphrase at startup")
	if err := f.Parse(args); err != nil {
		return options, err
	}
	options.plaintextDatabase = !*encrypted
	if f.NArg() != 0 {
		return options, errors.New("bootstrap accepts no positional arguments")
	}
	if _, err := config.WSSOrigin(options.endpoint); err != nil {
		return options, err
	}
	if addr, err := netip.ParseAddrPort(options.agentListen); err != nil || addr.Port() == 0 {
		return options, errors.New("invalid --agent-listen address")
	}
	if err := normalizeBootstrapOptions(&options); err != nil {
		return options, err
	}
	options.databasePath = filepath.Join(config.DefaultStateDir, "controller.db")
	options.certPath = filepath.Join(filepath.Dir(options.configPath), "server.crt")
	options.keyPath = filepath.Join(filepath.Dir(options.configPath), "server.key")
	options.agentCertPath = filepath.Join(filepath.Dir(options.configPath), "agent-listener.crt")
	options.agentKeyPath = filepath.Join(filepath.Dir(options.configPath), "agent-listener.key")
	return options, nil
}

// normalizeBootstrapOptions validates operator input before prompting or writing
// files. Absolute configuration paths also keep the generated TLS references
// valid when an operator supplies a relative --config path.
func normalizeBootstrapOptions(options *bootstrapOptions) error {
	options.adminName = strings.TrimSpace(options.adminName)
	if options.adminName == "" || len(options.adminName) > 128 || !utf8.ValidString(options.adminName) || strings.ContainsRune(options.adminName, '\x00') {
		return errors.New("--admin-name must be 1-128 bytes of valid UTF-8 without NUL")
	}
	for _, path := range []*string{&options.configPath, &options.proxyPath} {
		if strings.TrimSpace(*path) == "" {
			return errors.New("bootstrap configuration paths must not be empty")
		}
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return fmt.Errorf("resolve bootstrap configuration path: %w", err)
		}
		*path = absolute
	}
	return nil
}

// checkBootstrapAuthorityPath refuses both existing authority and recoverable
// files before bootstrap writes a keyslot or creates a database.
func checkBootstrapAuthorityPath(databasePath string) error {
	if err := store.CheckCreatePath(databasePath); err != nil {
		return fmt.Errorf("bootstrap requires a new authority database path: %w", err)
	}
	keyslotPath := storekey.Path(databasePath)
	if _, err := os.Lstat(keyslotPath); err == nil {
		return fmt.Errorf("bootstrap cannot replace database keyslot %s: %w", keyslotPath, os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect database keyslot %s: %w", keyslotPath, err)
	}
	return nil
}

// checkBootstrapTargets is repeated under the provisioning lock after input,
// so an earlier successful preflight never authorizes replacing newer files.
func checkBootstrapTargets(options bootstrapOptions) error {
	if _, err := os.Lstat(filepath.Join(filepath.Dir(options.configPath), "transport.yaml")); err == nil {
		return errors.New("legacy transport configuration found; use a clean installation")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Distinct flags can still name the same file through ../ or a symlinked
	// parent. Refuse aliases before one output can overwrite another format.
	paths := []string{options.databasePath, storekey.Path(options.databasePath), options.databasePath + "-wal", options.databasePath + "-shm", options.databasePath + "-journal",
		options.configPath, options.proxyPath, options.certPath, options.keyPath, options.agentCertPath, options.agentKeyPath}
	seen := make(map[string]string, len(paths))
	for _, path := range paths {
		canonical, err := bootstrapTargetPath(path)
		if err != nil {
			return fmt.Errorf("inspect bootstrap target %s: %w", path, err)
		}
		for other, previous := range seen {
			if canonical == other || strings.HasPrefix(canonical, other+string(filepath.Separator)) || strings.HasPrefix(other, canonical+string(filepath.Separator)) {
				return fmt.Errorf("bootstrap targets must use different paths without nesting: %s and %s", previous, path)
			}
		}
		seen[canonical] = path
	}
	if err := checkBootstrapAuthorityPath(options.databasePath); err != nil {
		return err
	}
	for _, path := range []string{options.configPath, options.proxyPath, options.certPath, options.keyPath, options.agentCertPath, options.agentKeyPath} {
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("bootstrap target %s is not a regular file", path)
			}
			return fmt.Errorf("%s: %w", path, os.ErrExist)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect generated configuration %s: %w", path, err)
		}
	}
	return nil
}

// bootstrapTargetPath resolves existing parent symlinks without requiring the
// target or its directory to exist. The final name is never followed: file
// publication separately refuses a symbolic link at that name.
func bootstrapTargetPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parent, suffix := filepath.Dir(absolute), filepath.Base(absolute)
	for {
		resolved, err := filepath.EvalSymlinks(parent)
		if err == nil {
			return filepath.Join(resolved, suffix), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if _, statErr := os.Lstat(parent); statErr == nil {
			// An existing parent that cannot resolve is a dangling symlink.
			return "", err
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", statErr
		}
		suffix = filepath.Join(filepath.Base(parent), suffix)
		parent = filepath.Dir(parent)
	}
}

// buildBootstrapPlan generates one local proxy credential and independent listener TLS pairs.
func buildBootstrapPlan(options bootstrapOptions) (bootstrapPlan, error) {
	proxyPSK := provisioning.RandomPSK()
	origin, err := config.WSSOrigin(options.endpoint)
	if err != nil {
		return bootstrapPlan{}, err
	}
	certPEM, keyPEM, err := generateServerCertificate(nil)
	if err != nil {
		return bootstrapPlan{}, err
	}
	agentCertPEM, agentKeyPEM, err := generateEndpointCertificate(origin.Hostname())
	if err != nil {
		return bootstrapPlan{}, err
	}
	var serverConfig config.Server
	serverConfig.Authentication.TOTPKey = identity.RandomHex(32)
	serverConfig.Server.AgentURL = options.endpoint
	serverConfig.Server.AgentListen = options.agentListen
	serverConfig.Server.APIListen = "127.0.0.1:9000"
	serverConfig.Server.TLSCert, serverConfig.Server.TLSKey = options.certPath, options.keyPath
	serverConfig.Server.AgentTLSCert, serverConfig.Server.AgentTLSKey = options.agentCertPath, options.agentKeyPath
	serverConfig.Server.ProxyInternalPSK = proxyPSK
	serverConfig.Server.LogLevel = "info"
	serverConfig.Server.Database = options.databasePath
	serverConfig.Server.PlaintextDatabase = options.plaintextDatabase
	serverConfig.Server.EventRetentionDays = 30
	var proxyConfig config.Proxy

	proxyConfig.Proxy.Listen = "127.0.0.1:3128"
	proxyConfig.Proxy.BackendURL = "https://" + serverConfig.Server.APIListen
	proxyConfig.Proxy.InternalPSK = proxyPSK
	proxyConfig.Proxy.TLSCA = options.certPath
	proxyConfig.Proxy.MaxConnections = config.DefaultProxyConnections
	proxyConfig.Proxy.MaxAgentConnections = config.DefaultProxyAgentConnections
	serverConfig.Server.ContentLimits = proxyConfig.Proxy.ConnectionLimits
	proxyConfig.Proxy.LogLevel = "info"
	return bootstrapPlan{serverConfig: serverConfig, proxyConfig: proxyConfig, certPEM: certPEM, keyPEM: keyPEM, agentCertPEM: agentCertPEM, agentKeyPEM: agentKeyPEM}, nil
}

// writeBootstrapPlan creates each output exclusively and reports the paths it published.
func writeBootstrapPlan(options bootstrapOptions, plan bootstrapPlan) ([]string, error) {
	serverYAML, err := yaml.Marshal(plan.serverConfig)
	if err != nil {
		return nil, err
	}
	proxyYAML, err := yaml.Marshal(plan.proxyConfig)
	if err != nil {
		return nil, err
	}
	files := []struct {
		path     string
		contents []byte
		mode     os.FileMode
		group    string
	}{
		{options.certPath, plan.certPEM, 0o644, "root"},
		{options.keyPath, plan.keyPEM, 0o640, "neodse-server"},
		{options.agentCertPath, plan.agentCertPEM, 0o644, "root"},
		{options.agentKeyPath, plan.agentKeyPEM, 0o640, "neodse-server"},
		{options.proxyPath, proxyYAML, 0o640, "neodse-proxy"},
		{options.configPath, serverYAML, 0o640, "neodse-server"},
	}
	var published []string
	for _, file := range files {
		if err := provisioning.CreateServiceFile(file.path, file.contents, file.mode, "root", file.group); err != nil {
			return published, err
		}
		published = append(published, file.path)
	}
	return published, nil
}

// createBootstrapDatabase exclusively creates the configured database and any keyslot.
func createBootstrapDatabase(ctx context.Context, settings config.ServerSettings, key, keyslot []byte) (*store.Store, error) {
	if err := checkBootstrapAuthorityPath(settings.Database); err != nil {
		return nil, err
	}
	if settings.PlaintextDatabase {
		if err := os.MkdirAll(filepath.Dir(settings.Database), 0o700); err != nil {
			return nil, err
		}
		return store.CreatePlaintext(ctx, settings.Database)
	}
	keyslotPath := storekey.Path(settings.Database)
	if err := provisioning.CreateServiceFile(keyslotPath, keyslot, 0o600, "neodse-server", "neodse-server"); err != nil {
		return nil, fmt.Errorf("write database keyslot: %w", err)
	}
	database, err := store.Create(ctx, settings.Database, key)
	if err != nil {
		_ = os.Remove(keyslotPath)
	}
	return database, err
}

// initializeBootstrapAuthority creates the first account and enables services.
func initializeBootstrapAuthority(ctx context.Context, options bootstrapOptions, serverConfig config.Server, key, keyslot []byte) error {
	databasePath := serverConfig.Server.Database
	database, err := createBootstrapDatabase(ctx, serverConfig.Server, key, keyslot)
	if err != nil {
		return fmt.Errorf("create controller database: %w", err)
	}
	controller := newServer(serverConfig, "bootstrap")
	controller.store = database
	_, code, err := controller.createServiceAccount(ctx, serviceAccountInput{Local: true, Name: options.adminName, GlobalRoles: globalRoles(true)}, true)
	closeProvisioningDatabase(controller)
	if err != nil {
		for _, path := range []string{databasePath, databasePath + "-wal", databasePath + "-shm", databasePath + "-journal"} {
			_ = os.Remove(path)
		}
		if !serverConfig.Server.PlaintextDatabase {
			_ = os.Remove(storekey.Path(databasePath))
		}
		return err
	}
	fmt.Fprintf(os.Stderr, "> Sign in as %q with this one-time code within 30 minutes and choose a password.\n", options.adminName)
	fmt.Fprintln(os.Stdout, code)
	if err := provisioning.Run("chown", "-h", "neodse-server:neodse-server", databasePath); err != nil {
		return err
	}
	if err = provisioning.Run("systemctl", "enable", "--now", "neodse-server.service", "neodse-proxy.service"); err != nil {
		return err
	}
	if !serverConfig.Server.PlaintextDatabase {
		fmt.Fprintln(os.Stderr, "> The controller starts locked. Run sudo neodse-server unlock now and after every restart.")
	}
	return nil
}

// The generated controller certificate lasts three years. The proxy verifies
// it for every authorization, so an expired certificate stops all display
// content: renew it with neodse-server renew-certificate before then.
const (
	serverCertificateCommonName = "NeoDSE controller"
	agentListenerCommonName     = "NeoDSE agent listener"
	serverCertificateYears      = 3
)

// generateServerCertificate creates a browser-compatible self-signed ECDSA certificate.
func generateServerCertificate(additionalAddresses []net.IP) ([]byte, []byte, error) {
	return generateListenerCertificate(serverCertificateCommonName, append([]net.IP{net.IPv4(127, 0, 0, 1)}, additionalAddresses...), nil)
}

func generateEndpointCertificate(hostname string) ([]byte, []byte, error) {
	if ip := net.ParseIP(hostname); ip != nil {
		return generateListenerCertificate(agentListenerCommonName, []net.IP{ip}, nil)
	}
	return generateListenerCertificate(agentListenerCommonName, nil, []string{hostname})
}

func generateListenerCertificate(commonName string, ipAddresses []net.IP, dnsNames []string) ([]byte, []byte, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	template := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(serverCertificateYears, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IPAddresses: ipAddresses, DNSNames: dnsNames}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// replaceCertificateFilesWithLock restores the previous pair if either durable
// write fails. Services must be stopped during renewal: two files cannot be
// renamed together. It borrows a caller-held exclusive directory lock only when
// that lock covers the key directory; otherwise it acquires its own.
func replaceCertificateFilesWithLock(certPath, keyPath string, certificatePEM, keyPEM []byte,
	writeFile func(string, []byte, os.FileMode, string, string) error, heldDirectory *os.File,
) error {
	if filepath.Clean(certPath) == filepath.Clean(keyPath) {
		return errors.New("certificate and private key require different paths")
	}
	directory := filepath.Dir(keyPath)
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return err
	}
	locked := false
	if heldDirectory != nil {
		heldInfo, err := heldDirectory.Stat()
		if err != nil {
			return err
		}
		directoryInfo, err := os.Stat(directory)
		if err != nil {
			return err
		}
		locked = heldInfo.IsDir() && os.SameFile(heldInfo, directoryInfo)
	}
	if !locked {
		lock, err := provisioning.LockDirectory(directory)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	certificate, err := provisioning.SnapshotFile(certPath, 1<<20)
	if err != nil {
		return fmt.Errorf("inspect certificate: %w", err)
	}
	key, err := provisioning.SnapshotFile(keyPath, 1<<20)
	if err != nil {
		return fmt.Errorf("inspect private key: %w", err)
	}
	restore := func(cause error) error {
		return errors.Join(cause, certificate.Restore(), key.Restore())
	}
	if err := writeFile(certPath, certificatePEM, 0o644, "root", "root"); err != nil {
		return restore(err)
	}
	if err := writeFile(keyPath, keyPEM, 0o640, "root", "neodse-server"); err != nil {
		return restore(err)
	}

	return nil
}
