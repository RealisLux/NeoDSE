// File purpose: Preserves no-follow database opens and durable publication of SQLite journals.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package store

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/util/vfsutil"
	"github.com/ncruces/go-sqlite3/vfs"
	_ "github.com/ncruces/go-sqlite3/vfs/xts"
)

const (
	databaseVFS  = "neodse-xts"
	plaintextVFS = "neodse-plaintext"
)

// init applies the same path and journal protections to both storage modes.
func init() {
	vfs.Register(plaintextVFS, noSymlinkVFS{VFS: vfs.Find("os")})
	vfs.Register(databaseVFS, noSymlinkVFS{VFS: vfs.Find("xts")})
}

type noSymlinkVFS struct {
	vfs.VFS
	// Tests inject directory-sync failure to verify that writes cannot proceed.
	syncDirectory func(string) error
}

// FullPathname rejects symbolic links in the absolute path supplied by open.
// The state directory's ancestors must remain outside service-account control.
func (filesystem noSymlinkVFS) FullPathname(name string) (string, error) {
	full, err := filesystem.VFS.FullPathname(name)
	if full != "" && full != name {
		return "", sqlite3.CANTOPEN_SYMLINK
	}
	return full, err
}

// verifyDatabaseHeader reads through the opened VFS after key setup. Querying
// even a read-only PRAGMA can recover or checkpoint an unrelated database.
func verifyDatabaseHeader(connection *sqlite3.Conn) error {
	raw, err := connection.FileControl("main", sqlite3.FCNTL_FILE_POINTER)
	if err != nil {
		return err
	}
	file, ok := raw.(io.ReaderAt)
	if !ok {
		return errors.New("cannot read SQLite database header")
	}
	// SQLite stores user_version and application_id as big-endian 32-bit fields
	// at offsets 60 and 68 in the main database header.
	var header [72]byte
	if _, err := file.ReadAt(header[:], 0); err != nil && !errors.Is(err, io.EOF) {
		return err
	} else if err != nil || string(header[:16]) != "SQLite format 3\x00" {
		return sqlite3.NOTADB
	}
	if binary.BigEndian.Uint32(header[68:]) != databaseApplicationID || binary.BigEndian.Uint32(header[60:]) != databaseFormatVersion {
		return errUnsupportedFormat
	}
	return nil
}

// OpenFilename makes journal names durable before SQLite can acknowledge a
// transaction. The pinned driver ignores a failure to open the parent directory.
func (filesystem noSymlinkVFS) OpenFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	file, flags, err := vfsutil.WrapOpenFilename(filesystem.VFS, name, flags)
	if err != nil {
		return nil, flags, err
	}
	if name != nil && flags&vfs.OPEN_CREATE != 0 &&
		flags&(vfs.OPEN_WAL|vfs.OPEN_MAIN_JOURNAL|vfs.OPEN_SUPER_JOURNAL) != 0 {
		synchronize := filesystem.syncDirectory
		if synchronize == nil {
			synchronize = syncDatabaseDirectory
		}
		if err := synchronize(name.String()); err != nil {
			_ = file.Close()
			return nil, flags, err
		}
	}
	return file, flags, err
}

// syncDatabaseDirectory persists a newly created database or journal name.
// SQLite's FULL synchronization separately persists subsequent file contents.
func syncDatabaseDirectory(path string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
