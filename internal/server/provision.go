// File purpose: Manages controller maintenance and device pairing.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/provisioning"
	"github.com/RealisLux/NeoDSE/internal/store"
)

// maintenanceCommands lists the root commands of neodse-server in the order --help shows them.
var maintenanceCommands = []struct{ name, summary string }{
	{"bootstrap", "Create the controller configuration, keys and database"},
	{"unlock", "Unlock an encrypted controller database after startup"},
	{"change-passphrase", "Replace the database passphrase"},
	{"approve-agent", "Approve a display pairing code in a tenant"},
	{"remove-agent", "Remove a display and revoke its identity"},
	{"recover-admin", "Issue a new administrator token"},
	{"renew-certificate", "Replace a generated API or agent listener certificate"},
}

// isProvisionCommand reports whether name selects a root maintenance command instead of the service.
func isProvisionCommand(name string) bool {
	for _, command := range maintenanceCommands {
		if command.name == name {
			return true
		}
	}
	return false
}

// runProvisionCommand dispatches the explicit controller provisioning subcommands.
func runProvisionCommand(ctx context.Context, args []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New("provisioning command is required")
	}
	if err := requireRoot(os.Geteuid(), args[0]); err != nil {
		return err
	}
	switch args[0] {
	case "bootstrap":
		return bootstrapServer(ctx, args[1:])
	case "renew-certificate":
		return renewServerCertificate(args[1:])
	case "approve-agent":
		return manageDevice(ctx, true, args[1:])
	case "remove-agent":
		return manageDevice(ctx, false, args[1:])
	case "recover-admin":
		return recoverAdministrator(ctx, args[1:])
	case "unlock":
		return unlockController(ctx, args[1:])
	case "change-passphrase":
		return changeDatabasePassphrase(ctx, args[1:])
	default:
		return fmt.Errorf("unknown server command %q", args[0])
	}
}

// requireRoot names the command and the privilege it needs. Configuration,
// state and the unlock socket are private, so an unprivileged command would
// otherwise fail later with a misleading missing-file or not-waiting error.
func requireRoot(uid int, command string) error {
	if uid != 0 {
		return fmt.Errorf("neodse-server %s must run as root; run it with sudo", command)
	}
	return nil
}

// renewServerCertificate rotates one generated listener certificate and its key.
func renewServerCertificate(args []string) error {
	configPath, addressValue := config.DefaultServerPath, ""
	flags := flag.NewFlagSet("renew-certificate", flag.ContinueOnError)
	flags.StringVar(&configPath, "config", configPath, "server configuration path")
	listener := flags.String("listener", "api", "certificate to renew (api or agent)")
	flags.StringVar(&addressValue, "address", addressValue, "controller IPv4 address included in the certificate (default: keep the current certificate's addresses)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("renew-certificate accepts no positional arguments")
	}
	if *listener == "agent" && addressValue != "" {
		return errors.New("--address applies only to the API certificate; the agent listener uses server.agent_url")
	}
	loaded, err := config.LoadServer(configPath)
	if err != nil {
		return fmt.Errorf("load server configuration: %w", err)
	}
	err = replaceListenerCertificate(loaded.Server, *listener, addressValue, provisioning.WriteServiceFile)
	if err != nil {
		return fmt.Errorf("renew %s certificate: %w", *listener, err)
	}
	if *listener == "agent" {
		fmt.Fprintln(os.Stderr, "> Agent listener certificate renewed. Restart neodse-server and update displays that pin this certificate with neodse-agent trust-server.")
	} else {
		fmt.Fprintln(os.Stderr, "> API certificate renewed. Restart neodse-server and neodse-proxy, then distribute the new certificate to API clients.")
	}
	return nil
}

// replaceListenerCertificate publishes only the selected listener's files.
func replaceListenerCertificate(settings config.ServerSettings, listener, address string, writeFile func(string, []byte, os.FileMode, string, string) error) error {
	var certPath, keyPath string
	var certPEM, keyPEM []byte
	var err error
	switch listener {
	case "agent":
		certPath, keyPath = settings.AgentTLSCert, settings.AgentTLSKey
		if _, err := renewableCertificateAddresses(certPath, agentListenerCommonName); err != nil {
			return err
		}
		origin, parseErr := config.WSSOrigin(settings.AgentURL)
		if parseErr != nil {
			return parseErr
		}
		certPEM, keyPEM, err = generateEndpointCertificate(origin.Hostname())
	case "api":
		certPath, keyPath = settings.TLSCert, settings.TLSKey
		addresses, addressErr := renewalAPIAddresses(certPath, address)
		if addressErr != nil {
			return addressErr
		}
		certPEM, keyPEM, err = generateServerCertificate(addresses)
	default:
		return errors.New("--listener must be api or agent")
	}
	if err != nil {
		return err
	}
	defer clear(keyPEM)
	return replaceCertificateFilesWithLock(certPath, keyPath, certPEM, keyPEM, writeFile, nil)
}

func renewalAPIAddresses(certPath, address string) ([]net.IP, error) {
	current, err := renewableCertificateAddresses(certPath, serverCertificateCommonName)
	if err != nil || address == "" {
		return current, err
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, errors.New("--address must be a unicast IPv4 address")
	}
	if ip == netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		return nil, nil
	}
	return []net.IP{net.IP(ip.AsSlice())}, nil
}

// renewableCertificateAddresses returns the non-loopback IPv4 addresses of a
// certificate generated by neodse-server. Other certificates belong to an
// organizational CA and are renewed there, so they are not replaced implicitly.
func renewableCertificateAddresses(path, commonName string) ([]net.IP, error) {
	contents, err := provisioning.ReadBoundedFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(contents)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificate PEM is invalid")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if certificate.Subject.CommonName != commonName || certificate.Issuer.CommonName != commonName || certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) != nil {
		return nil, errors.New("certificate was not generated by neodse-server; renew it with its issuing CA")
	}
	var addresses []net.IP
	for _, address := range certificate.IPAddresses {
		if ipv4 := address.To4(); ipv4 != nil && !ipv4.Equal(net.IPv4(127, 0, 0, 1)) {
			addresses = append(addresses, ipv4)
		}
	}
	return addresses, nil
}

// recoverAdministrator restores API administration from the controller host
// when every administrator token has been lost, disabled or has expired. The
// named account becomes an enabled, non-expiring administrator with a new token.
func recoverAdministrator(ctx context.Context, args []string) error {
	configPath, name := config.DefaultServerPath, "recovery-admin"
	flags := flag.NewFlagSet("recover-admin", flag.ContinueOnError)
	flags.StringVar(&configPath, "config", configPath, "server configuration path")
	flags.StringVar(&name, "name", name, "administrator account to create or restore")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("recover-admin accepts no positional arguments")
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 || !utf8.ValidString(name) {
		return errors.New("--name must be 1-128 bytes of valid UTF-8")
	}
	loaded, err := config.LoadServer(configPath)
	if err != nil {
		return err
	}
	server := newServer(loaded, "provisioning")
	if err := server.openMaintenanceDatabase(ctx, os.Stdin, os.Stderr); err != nil {
		return err
	}
	defer closeProvisioningDatabase(server)
	storeContext, cancel := context.WithTimeout(ctx, storeOperationTimeout)
	defer cancel()
	account, token, err := server.store.RestoreAdministrator(storeContext, name, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("restore administrator: %w", err)
	}
	fmt.Fprintf(os.Stderr, "> Administrator %q restored; earlier tokens for this account no longer work.\n", account.Name)
	fmt.Fprintln(os.Stderr, "> Store this administrator token now; it will not be shown again.")
	fmt.Fprintln(os.Stdout, token)
	return nil
}

// closeProvisioningDatabase releases store resources after a one-shot command
// and returns the database files to the service account. chown -h never follows
// a symlink: that account controls the state directory, and root must not act on
// whatever it points a database file name at.
func closeProvisioningDatabase(s *Server) {
	_ = s.store.Close()
	for _, path := range []string{s.config.Server.Database, s.config.Server.Database + "-wal", s.config.Server.Database + "-shm"} {
		if _, err := os.Lstat(path); err == nil {
			_ = provisioning.Run("chown", "-h", "neodse-server:neodse-server", path)
		}
	}
}

// manageDevice keeps pairing codes off the command line.
func manageDevice(ctx context.Context, approve bool, args []string) error {
	name := "remove-agent"
	if approve {
		name = "approve-agent"
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	path := f.String("config", config.DefaultServerPath, "controller configuration")
	tenant := f.String("tenant", "", "tenant identifier")
	var id string
	var friendly string
	if approve {
		f.StringVar(&id, "replace", "", "replace an existing display in this tenant")
		f.StringVar(&friendly, "friendly-name", "", "display label")
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if !approve && f.NArg() == 1 {
		id = f.Arg(0)
	} else if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if !validHexBytes(*tenant, 16) {
		return errors.New("valid --tenant identifier required")
	}
	if (!approve || id != "") && !identity.ValidAgentID(id) {
		return errors.New("valid display identifier required")
	}
	cfg, err := config.LoadServer(*path)
	if err != nil {
		return err
	}
	s := newServer(cfg, "maintenance")
	if err = s.openMaintenanceDatabase(ctx, os.Stdin, os.Stderr); err != nil {
		return err
	}
	defer closeProvisioningDatabase(s)
	if !approve {
		return s.store.RemoveAgent(ctx, *tenant, id)
	}
	if cfg.Server.DisablePairing {
		return errors.New("enrollment is disabled")
	}
	friendly = strings.TrimSpace(friendly)
	if !identity.ValidFriendlyName(friendly) {
		return errors.New("invalid friendly name")
	}
	raw, err := provisioning.ReadPassphrase(ctx, os.Stdin, os.Stderr, "Pairing code: ", 16)
	if err != nil {
		return err
	}
	defer clear(raw)
	code := pairingCode(string(raw))
	if code == "" {
		return errors.New("invalid pairing code")
	}
	request, err := s.store.PreviewPairing(ctx, code, s.now())
	if err != nil {
		return err
	}
	if friendly == "" {
		friendly = request.FriendlyName
	}
	decision := store.Approval{TenantID: *tenant, AgentID: id, Code: code, RequestID: request.RequestID, FriendlyName: friendly}
	if err = s.approveDevice(ctx, &decision); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "Approved %q in tenant %s as %s\n", request.Hostname, *tenant, decision.AgentID)
	return nil
}
