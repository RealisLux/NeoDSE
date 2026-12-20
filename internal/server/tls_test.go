// File purpose: Verifies that generated HTTPS certificates are browser-compatible and correctly scoped.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/provisioning"
)

// TestCertificateReplacementInstallsMatchingPair checks usable keys and intended permissions.
func TestCertificateReplacementInstallsMatchingPair(t *testing.T) {
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "server.crt"), filepath.Join(directory, "server.key")
	certificate, key, err := generateServerCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	writer := func(path string, contents []byte, mode os.FileMode, _, _ string) error {
		return provisioning.AtomicWrite(path, contents, mode)
	}
	if err := replaceCertificateFilesWithLock(certPath, keyPath, certificate, key, writer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("installed TLS pair is unusable: %v", err)
	}
	for path, mode := range map[string]os.FileMode{certPath: 0o644, keyPath: 0o640} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Errorf("incorrect TLS file permissions: %s: %v", path, err)
		}
	}
}

// TestCertificateReplacementRejectsUnsafePaths verifies both targets before publishing either.
func TestCertificateReplacementRejectsUnsafePaths(t *testing.T) {
	directory := t.TempDir()
	certPath := filepath.Join(directory, "server.crt")
	if err := os.WriteFile(certPath, []byte("original certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "server.key")
	if err := os.Symlink(certPath, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{certPath, link, directory} {
		writer := func(string, []byte, os.FileMode, string, string) error {
			t.Error("unsafe key path was detected only after publication started")
			return errors.New("unexpected write")
		}
		if err := replaceCertificateFilesWithLock(certPath, path, []byte("new certificate"), []byte("new key"), writer, nil); err == nil {
			t.Errorf("unsafe certificate/key combination was accepted: %s", path)
		}
	}
}

// TestCertificateReplacementRejectsConcurrentWriter prevents interleaved certificate/key pairs.
func TestCertificateReplacementRejectsConcurrentWriter(t *testing.T) {
	directory := t.TempDir()
	lock, err := provisioning.LockDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	writer := func(string, []byte, os.FileMode, string, string) error {
		t.Error("concurrent replacement reached the file writer")
		return nil
	}
	if err := replaceCertificateFilesWithLock(filepath.Join(directory, "server.crt"), filepath.Join(directory, "server.key"), nil, nil, writer, nil); err == nil {
		t.Fatal("concurrent certificate replacement was admitted")
	}
	otherLock, err := provisioning.LockDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer otherLock.Close()
	if err := replaceCertificateFilesWithLock(filepath.Join(directory, "server.crt"), filepath.Join(directory, "server.key"), nil, nil, writer, otherLock); err == nil {
		t.Fatal("unrelated directory lock bypassed concurrent-writer protection")
	}
}

// TestCertificateReplacementReusesBootstrapLock permits custom bootstrap paths
// in the already locked configuration directory without releasing the caller's lock.
func TestCertificateReplacementReusesBootstrapLock(t *testing.T) {
	directory := t.TempDir()
	lock, err := provisioning.LockDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	certPath, keyPath := filepath.Join(directory, "server.crt"), filepath.Join(directory, "server.key")
	certificate, key, err := generateServerCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	writer := func(path string, contents []byte, mode os.FileMode, _, _ string) error {
		return provisioning.AtomicWrite(path, contents, mode)
	}
	if err := replaceCertificateFilesWithLock(certPath, keyPath, certificate, key, writer, lock); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("installed TLS pair is unusable: %v", err)
	}
	if second, err := provisioning.LockDirectory(directory); err == nil {
		_ = second.Close()
		t.Fatal("certificate replacement released the caller's bootstrap lock")
	}
}

// TestCertificateReplacementFailureRestoresPair covers failures before and after a rename.
func TestCertificateReplacementFailureRestoresPair(t *testing.T) {
	for _, existing := range []bool{false, true} {
		for _, failAfterWrite := range []bool{false, true} {
			name := "new"
			if existing {
				name = "existing"
			}
			if failAfterWrite {
				name += "-after-publication"
			}
			t.Run(name, func(t *testing.T) {
				directory := t.TempDir()
				certPath, keyPath := filepath.Join(directory, "server.crt"), filepath.Join(directory, "server.key")
				original := map[string]string{certPath: "original certificate", keyPath: "original key"}
				if existing {
					for path, value := range original {
						if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
							t.Fatal(err)
						}
					}
				}
				failure := errors.New("injected key installation failure")
				writer := func(path string, contents []byte, mode os.FileMode, _, _ string) error {
					if path == keyPath && !failAfterWrite {
						return failure
					}
					if err := provisioning.AtomicWrite(path, contents, mode); err != nil {
						return err
					}
					if path == keyPath {
						return failure
					}
					return nil
				}
				err := replaceCertificateFilesWithLock(certPath, keyPath, []byte("new certificate"), []byte("new key"), writer, nil)
				if !errors.Is(err, failure) {
					t.Fatalf("lost installation error: %v", err)
				}
				for path, want := range original {
					value, err := os.ReadFile(path)
					if !existing {
						if !errors.Is(err, os.ErrNotExist) {
							t.Errorf("partial bootstrap left %s: %v", path, err)
						}
						continue
					}
					if err != nil || string(value) != want {
						t.Errorf("TLS pair was not restored: %s: %q, %v", path, value, err)
					}
					if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
						t.Errorf("original permissions were not restored: %s: %v", path, err)
					}
				}
			})
		}
	}
}

// TestGenerateServerCertificateUsesECDSAP256 verifies generate server certificate uses ecdsap 256.
func TestGenerateServerCertificateUsesECDSAP256(t *testing.T) {
	address := net.ParseIP("10.4.10.65")
	certificatePEM, keyPEM, err := generateServerCertificate([]net.IP{address})
	if err != nil {
		t.Fatal(err)
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" {
		t.Fatal("certificate PEM was not generated")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve.Params().Name != "P-256" {
		t.Fatalf("certificate public key is %T, want ECDSA P-256", certificate.PublicKey)
	}
	if certificate.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("signature algorithm is %s, want ECDSA-SHA256", certificate.SignatureAlgorithm)
	}
	if err := certificate.VerifyHostname(address.String()); err != nil {
		t.Fatalf("controller address is absent from certificate SANs: %v", err)
	}
	if err := certificate.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("loopback address is absent from certificate SANs: %v", err)
	}
	if len(certificate.IPAddresses) != 2 {
		t.Fatalf("certificate IP SANs = %v, want loopback and custom address", certificate.IPAddresses)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		t.Fatal("PKCS#8 private key PEM was not generated")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parsedKey.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("private key is %T, want ECDSA", parsedKey)
	}
}

// TestGenerateServerCertificateUsesOnlyLoopbackByDefault verifies bootstrap certificate SANs remain local.
func TestGenerateServerCertificateUsesOnlyLoopbackByDefault(t *testing.T) {
	certificatePEM, _, err := generateServerCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	certificateBlock, _ := pem.Decode(certificatePEM)
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" {
		t.Fatal("certificate PEM was not generated")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(certificate.IPAddresses) != 1 || !certificate.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("certificate IP SANs = %v, want only 127.0.0.1", certificate.IPAddresses)
	}
}

// TestGenerateServerCertificateLastsThreeYears keeps the documented renewal period.
func TestGenerateServerCertificateLastsThreeYears(t *testing.T) {
	certificatePEM, _, err := generateServerCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certificatePEM)
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Now().AddDate(serverCertificateYears, 0, 0)
	if difference := certificate.NotAfter.Sub(want); difference < -time.Hour || difference > time.Hour || serverCertificateYears != 3 {
		t.Fatalf("certificate expires %s, want about %s", certificate.NotAfter, want)
	}
}

// TestCertificateExpiryWarning warns within the renewal window and after expiry.
func TestCertificateExpiryWarning(t *testing.T) {
	now := time.Date(2029, 9, 1, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		notAfter time.Time
		want     string
	}{
		{now.AddDate(1, 0, 0), ""},
		{now.Add(certificateRenewalWarning + time.Hour), ""},
		{now.Add(10*24*time.Hour + time.Hour), "expires on 2029-09-11 (10 days)"},
		{now.Add(-time.Hour), "expired on 2029-09-01"},
	} {
		warning := certificateExpiryWarning("agent", test.notAfter, now)
		if (test.want == "") != (warning == "") || !strings.Contains(warning, test.want) {
			t.Errorf("expiry %s warning = %q, want %q", test.notAfter, warning, test.want)
		}
	}
	var reports []string
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reportCertificateExpiry(ctx, "agent", now.Add(-time.Hour), func() time.Time { return now }, func(format string, values ...any) {
		reports = append(reports, fmt.Sprintf(format, values...))
	})
	if len(reports) != 2 || !strings.Contains(reports[0], "| Agent certificate valid until 2029-09-01") || !strings.Contains(reports[1], "renew-certificate --listener agent") {
		t.Fatalf("startup certificate reports = %q", reports)
	}
}

// TestRenewalKeepsGeneratedCertificateAddresses renews controller-generated
// certificates in place and refuses to silently replace an organizational one.
func TestRenewalKeepsGeneratedCertificateAddresses(t *testing.T) {
	directory := t.TempDir()
	write := func(name string, contents []byte) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	lan, _, err := generateServerCertificate([]net.IP{net.ParseIP("192.168.50.10")})
	if err != nil {
		t.Fatal(err)
	}
	loopback, _, err := generateServerCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if addresses, err := renewableCertificateAddresses(write("lan.crt", lan), serverCertificateCommonName); err != nil || len(addresses) != 1 || !addresses[0].Equal(net.ParseIP("192.168.50.10")) {
		t.Fatalf("LAN certificate addresses = %v, %v", addresses, err)
	}
	if addresses, err := renewableCertificateAddresses(write("loopback.crt", loopback), serverCertificateCommonName); err != nil || len(addresses) != 0 {
		t.Fatalf("loopback certificate addresses = %v, %v", addresses, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Organization CA"}, IsCA: true, BasicConstraintsValid: true}
	template := x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: serverCertificateCommonName},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &issuer, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	organizational := write("organizational.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for _, path := range []string{organizational, write("invalid.crt", []byte("not a certificate")), filepath.Join(directory, "missing.crt")} {
		for _, address := range []string{"", "192.0.2.1"} {
			if _, err := renewalAPIAddresses(path, address); err == nil {
				t.Errorf("%s was accepted for renewal with address %q", filepath.Base(path), address)
			}
		}
	}
}

func listenerTestFiles(t *testing.T) (bootstrapOptions, bootstrapPlan) {
	t.Helper()
	options := bootstrapTestPaths(t)
	options.endpoint = "wss://devices.example:8443"
	plan, err := buildBootstrapPlan(options)
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		options.certPath: plan.certPEM, options.keyPath: plan.keyPEM,
		options.agentCertPath: plan.agentCertPEM, options.agentKeyPath: plan.agentKeyPEM,
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return options, plan
}

// TestListenerTLSIdentities exercises the bootstrap credentials and production
// TLS policies on actual connections, including enrollment's certificate probe.
func TestListenerTLSIdentities(t *testing.T) {
	options, plan := listenerTestFiles(t)
	if plan.proxyConfig.Proxy.TLSCA != options.certPath {
		t.Fatal("proxy trust does not point to management certificate")
	}
	api, agent, err := listenerTLSConfigs(plan.serverConfig.Server, options.configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, hostname    string
		config            *tls.Config
		trust, other      []byte
		wantClientRequest bool
	}{
		{"api", "127.0.0.1", api, plan.certPEM, plan.agentCertPEM, false},
		{"agent", "devices.example", agent, plan.agentCertPEM, plan.certPEM, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(nil)
			server.TLS = tc.config
			server.StartTLS()
			defer server.Close()
			for _, valid := range []bool{true, false} {
				roots := x509.NewCertPool()
				trust := tc.trust
				if !valid {
					trust = tc.other
				}
				if !roots.AppendCertsFromPEM(trust) {
					t.Fatal("invalid trust PEM")
				}
				requested := false
				client := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: tc.hostname, RootCAs: roots,
					GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
						requested = true
						return &tls.Certificate{}, nil
					},
				}
				conn, err := tls.Dial("tcp", server.Listener.Addr().String(), client)
				if err == nil {
					conn.Close()
				}
				if (err == nil) != valid {
					t.Fatalf("own certificate = %v, handshake error = %v", valid, err)
				}
				if valid && requested != tc.wantClientRequest {
					t.Fatalf("requested client certificate = %v", requested)
				}
			}
		})
	}
	// A copied key pair must also be rejected when all four paths are distinct.
	if err := os.WriteFile(options.agentCertPath, plan.certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.agentKeyPath, plan.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := listenerTLSConfigs(plan.serverConfig.Server, options.configPath); err == nil {
		t.Fatal("accepted shared API and agent key")
	}
}

func TestRenewSelectedListener(t *testing.T) {
	options, plan := listenerTestFiles(t)
	settings := plan.serverConfig.Server
	settings.AgentURL = "wss://192.0.2.42:8443"
	write := func(path string, data []byte, mode os.FileMode, _, _ string) error {
		return provisioning.AtomicWrite(path, data, mode)
	}
	beforeAPI, beforeAgent, err := listenerTLSConfigs(settings, options.configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"agent", "api"} {
		address := ""
		if role == "api" {
			address = "192.0.2.30"
		}
		if err := replaceListenerCertificate(settings, role, address, write); err != nil {
			t.Fatal(err)
		}
		api, agent, err := listenerTLSConfigs(settings, options.configPath)
		if err != nil {
			t.Fatal(err)
		}
		apiChanged := !api.Certificates[0].Leaf.Equal(beforeAPI.Certificates[0].Leaf)
		agentChanged := !agent.Certificates[0].Leaf.Equal(beforeAgent.Certificates[0].Leaf)
		if apiChanged != (role == "api") || agentChanged != (role == "agent") {
			t.Fatalf("%s renewal changed wrong credentials", role)
		}
		if err := agent.Certificates[0].Leaf.VerifyHostname("192.0.2.42"); err != nil {
			t.Fatal(err)
		}
		if api.Certificates[0].Leaf.VerifyHostname("192.0.2.42") == nil {
			t.Fatal("API certificate includes agent address")
		}
		if role == "api" && api.Certificates[0].Leaf.VerifyHostname(address) != nil {
			t.Fatal("renewed API certificate is missing the new management address")
		}
		beforeAPI, beforeAgent = api, agent
	}
}
