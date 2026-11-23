// File purpose: Verifies that permission checks and bounded reads use one descriptor.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package regularfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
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
	if data, err := Read(path, 3, nil); err == nil || data != nil {
		t.Fatal("oversized replacement returned data")
	}
	denied := errors.New("permission check failed")
	if data, err := Read(path, 32, func(os.FileInfo) error { return denied }); !errors.Is(err, denied) || data != nil {
		t.Fatal("read returned data after the permission check failed")
	}
}

func TestReadRejectsSymlinksAndDirectories(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, link} {
		if _, err := Read(path, 32, nil); err == nil {
			t.Errorf("read accepted %s", path)
		}
	}
}
