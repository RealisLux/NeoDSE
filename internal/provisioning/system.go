// File purpose: Provides random secrets, fixed external commands, and atomic writes for provisioning.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package provisioning

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/regularfile"
)

// RandomPSK returns a cryptographically random application pre-shared key.
func RandomPSK() string {
	return identity.RandomHex(keyderivation.PSKBytes)
}

// Run executes a fixed-path maintenance command with a deadline. Helpers receive
// no stdin, and their output is discarded.
func Run(name string, args ...string) error {
	paths := map[string]string{
		"systemctl": "/usr/bin/systemctl",
		"chown":     "/usr/bin/chown",
	}
	path, ok := paths[name]
	if !ok {
		return fmt.Errorf("executable %q is not permitted", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- EXC-PROVISIONING-COMMAND: path is selected from the fixed allowlist above.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// ReadBoundedFile opens an operator-selected file without following its final
// symlink and caps memory use. Provisioning callers validate the decoded data
// before using it.
func ReadBoundedFile(path string, maximum int64) ([]byte, error) {
	return regularfile.Read(path, maximum, nil)
}

// FileSnapshot captures one bounded regular file so a multi-file provisioning
// operation can restore its starting point after a later step fails.
type FileSnapshot struct {
	path     string
	contents []byte
	mode     os.FileMode
	uid      int
	gid      int
	exists   bool
}

// SnapshotFile refuses symbolic links and non-regular files. A missing file is
// a valid snapshot and is removed by Restore if the operation created it.
func SnapshotFile(path string, maximum int64) (FileSnapshot, error) {
	snapshot := FileSnapshot{path: path}
	contents, err := regularfile.Read(path, maximum, func(info os.FileInfo) error {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("provisioning target ownership is unavailable")
		}
		snapshot.mode = info.Mode().Perm()
		snapshot.uid, snapshot.gid = int(stat.Uid), int(stat.Gid)
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	snapshot.contents = contents
	snapshot.exists = true
	return snapshot, nil
}

// Exists reports whether the target existed when the snapshot was captured.
func (s FileSnapshot) Exists() bool {
	return s.exists
}

// Restore atomically restores an existing file, or removes a file created by
// the failed operation when the target did not initially exist.
func (s FileSnapshot) Restore() error {
	if !s.exists {
		if err := os.Remove(s.path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		directory, err := os.Open(filepath.Dir(s.path))
		if err != nil {
			return err
		}
		defer directory.Close()
		return directory.Sync()
	}
	return AtomicWriteOwned(s.path, s.contents, s.mode, s.uid, s.gid)
}
