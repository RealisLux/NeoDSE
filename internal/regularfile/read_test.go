// File purpose: Verifies that permission checks and bounded reads use one descriptor.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package regularfile

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadUsesCheckedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := Read(path, 3, func(info os.FileInfo) error {
		if info.Size() != 3 {
			t.Fatalf("checked file size = %d", info.Size())
		}
		if err := os.Rename(path, path+".previous"); err != nil {
			return err
		}
		return os.WriteFile(path, []byte("replacement"), 0600)
	})
	if err != nil || string(data) != "old" {
		t.Fatalf("read %q, %v", data, err)
	}
	for _, limit := range []int64{0, 3, math.MaxInt64} {
		if data, err := Read(path, limit, nil); err == nil || data != nil {
			t.Fatalf("accepted oversized replacement or invalid limit %d", limit)
		}
	}
	denied := errors.New("permission check failed")
	if data, err := Read(path, 32, func(os.FileInfo) error { return denied }); !errors.Is(err, denied) || data != nil {
		t.Fatal("read returned data after the permission check failed")
	}
}

func TestCertificateFilePolicy(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadCertificate(target); err != nil || string(data) != "data" {
		t.Fatalf("certificate = %q, %v", data, err)
	}
	for _, path := range []string{dir, link} {
		if _, err := ReadCertificate(path); err == nil {
			t.Errorf("accepted unsafe certificate file %s", path)
		}
	}
	if err := os.Chmod(target, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCertificate(target); err == nil {
		t.Fatal("writable trust anchor accepted")
	}
}

func TestReadTrustAnchorRejectsFIFOWithoutWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadCertificate(path); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("FIFO error = %v", err)
		}
	case <-time.After(time.Second):
		fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = syscall.Close(fd)
		}
		t.Fatal("trust anchor load blocked opening a FIFO")
	}
}
