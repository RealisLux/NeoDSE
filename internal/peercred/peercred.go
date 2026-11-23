// File purpose: Reads the kernel-authenticated user of a connected Unix socket peer.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package peercred identifies the local process on the other end of a Unix
// socket from credentials that the kernel records at connect time.
package peercred

import (
	"net"

	"golang.org/x/sys/unix"
)

// Matches reports whether the kernel authenticated the expected UID on this Unix socket.
func Matches(conn net.Conn, uid uint32) bool {
	connection, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	var matches bool
	err = raw.Control(func(fd uintptr) {
		credential, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		matches = err == nil && credential.Uid == uid
	})
	return err == nil && matches
}
