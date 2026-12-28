// File purpose: Reads bounded regular files after checking the opened descriptor.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package regularfile

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"syscall"
)

// Read refuses a final symlink and opens without blocking on a FIFO.
// The optional check inspects the same file descriptor that supplies the bytes.
func Read(path string, limit int64, check func(os.FileInfo) error) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	return ReadOpened(file, limit, check)
}

// ReadOpened applies Read's checks to an existing file. The caller closes it.
func ReadOpened(file *os.File, limit int64, check func(os.FileInfo) error) ([]byte, error) {
	if limit < 1 || limit == math.MaxInt64 {
		return nil, errors.New("invalid file size limit")
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if check != nil {
		if err := check(info); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds %d bytes", limit)
	}
	return data, nil
}

// ReadCertificate reads public certificates and trust anchors owned by
// root or this service. Private keys have stricter access requirements.
func ReadCertificate(path string) ([]byte, error) {
	return Read(path, 1<<20, func(info os.FileInfo) error {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid()) {
			return errors.New("unexpected certificate file owner")
		}
		if info.Mode().Perm()&0o022 != 0 {
			return errors.New("certificate file is writable by group or others")
		}
		return nil
	})
}
