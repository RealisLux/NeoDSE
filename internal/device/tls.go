// File purpose: Establishes TLS identity and trust for agent WebSockets.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package device

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"github.com/RealisLux/NeoDSE/internal/config"
	"github.com/RealisLux/NeoDSE/internal/regularfile"
)

func Fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// NewPrivateKey generates the device's long-lived P-256 signing key.
func NewPrivateKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// NewCertificate issues the self-signed client leaf for a locally generated key.
func NewCertificate(id string, keyPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("expected a PKCS#8 device private key")
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("device private key must use ECDSA P-256")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: id},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func readCertificateFile(path string) ([]byte, error) {
	return regularfile.Read(path, 1<<20, func(info os.FileInfo) error {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid()) {
			return errors.New("unexpected certificate file owner")
		}
		if info.Mode().Perm()&0022 != 0 {
			return errors.New("certificate file is writable by group or others")
		}
		return nil
	})
}

func Trust(cfg config.AgentSettings) (*tls.Config, error) {
	conf := &tls.Config{MinVersion: tls.VersionTLS13}
	if cfg.CAFile != "" {
		data, err := readCertificateFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(data) {
			return nil, errors.New("invalid controller CA bundle")
		}
	}
	if cfg.PinnedCertificate != "" {
		block, _ := pem.Decode([]byte(cfg.PinnedCertificate))
		if block == nil {
			return nil, errors.New("invalid pinned certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		conf.RootCAs = x509.NewCertPool()
		conf.RootCAs.AddCert(cert)
		conf.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, cert.Raw) {
				return errors.New("controller certificate pin changed")
			}
			return nil
		}
	}
	return conf, nil
}

// SettingsCacheKey binds local settings to this device, controller origin
// and trust configuration. It is independent of all transport credentials.
func SettingsCacheKey(cfg config.Agent) ([]byte, error) {
	trust := []byte(cfg.Agent.PinnedCertificate)
	if cfg.Agent.CAFile != "" {
		ca, err := readCertificateFile(cfg.Agent.CAFile)
		if err != nil {
			return nil, err
		}
		trust = ca
	}
	key, err := config.ReadPrivateFile(cfg.Agent.TLSKey)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	salt := sha256.Sum256(trust)
	return hkdf.Key(sha256.New, key, salt[:], "neodse/display-cache/v1\x00"+cfg.Transport.URL, sha256.Size)
}

// LoadKeyPair validates the certificate file and its binding to the supplied key.
func LoadKeyPair(path string, keyPEM []byte) (tls.Certificate, error) {
	certPEM, err := readCertificateFile(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// Client returns the expiry of the exact identity installed in the TLS transport.
func Client(cfg config.AgentSettings) (*http.Client, time.Time, error) {
	conf, err := Trust(cfg)
	if err != nil {
		return nil, time.Time{}, err
	}
	keyPEM, err := config.ReadPrivateFile(cfg.TLSKey)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer clear(keyPEM)
	cert, err := LoadKeyPair(cfg.TLSCert, keyPEM)
	if err != nil {
		return nil, time.Time{}, err
	}
	conf.Certificates = []tls.Certificate{cert}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: conf, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, cert.Leaf.NotAfter, nil
}

// Probe uses normal TLS verification, exposing a self-signed leaf only for explicit enrollment.
func Probe(ctx context.Context, origin string, cfg config.AgentSettings) (*x509.Certificate, error) {
	u, err := config.WSSOrigin(origin)
	if err != nil {
		return nil, err
	}
	conf, err := Trust(cfg)
	if err != nil {
		return nil, err
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: conf}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err == nil {
		return nil, conn.Close()
	}
	var failure *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	if cfg.CAFile != "" || cfg.PinnedCertificate != "" || !errors.As(err, &failure) || !errors.As(err, &unknown) || len(failure.UnverifiedCertificates) != 1 {
		return nil, err
	}
	cert := failure.UnverifiedCertificates[0]
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err = cert.Verify(x509.VerifyOptions{DNSName: u.Hostname(), Roots: roots}); err != nil {
		return nil, err
	}
	return cert, nil
}

// ChannelKey binds application authentication to the actual TLS control connection.
func ChannelKey(state *tls.ConnectionState) ([]byte, error) {
	if state == nil || state.Version != tls.VersionTLS13 {
		return nil, errors.New("TLS 1.3 control connection required")
	}
	return state.ExportKeyingMaterial("EXPORTER-NeoDSE-control-v2", nil, 32)
}
