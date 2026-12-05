// File purpose: Copies full-duplex TCP streams with shared idle deadlines.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package relay forwards bytes between a client and its upstream connection.
package relay

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

const IdleTimeout = 5 * time.Minute

type Transfer struct {
	Direction string
	Bytes     int64
	Err       error
}

// Copy closes both sockets when either direction ends and returns transfers in
// completion order. Activity in either direction keeps a one-way stream alive.
func Copy(client, upstream net.Conn, idle time.Duration) [2]Transfer {
	start := time.Now()
	var last atomic.Int64
	done := make(chan Transfer, 2)
	copyDirection := func(direction string, dst, src net.Conn) {
		var total int64
		buf := make([]byte, 32<<10)
		_ = src.SetReadDeadline(time.Time{})
		for {
			n, readErr := src.Read(buf)
			if n > 0 {
				last.Store(int64(time.Since(start)))
				written, err := writeAll(dst, buf[:n], idle)
				total += int64(written)
				if err != nil {
					done <- Transfer{direction, total, err}
					return
				}
			}
			if readErr == nil {
				continue
			}
			if errors.Is(readErr, io.EOF) {
				readErr = nil
			}
			done <- Transfer{direction, total, readErr}
			return
		}
	}
	go copyDirection("client_to_upstream", upstream, client)
	go copyDirection("upstream_to_client", client, upstream)

	// An expired read permanently closes a WebSocket NetConn. Check activity
	// across both directions before interrupting either outstanding read.
	timer := time.NewTimer(idle)
	defer timer.Stop()
	var first Transfer
	expired := false
wait:
	for {
		select {
		case first = <-done:
			break wait
		case <-timer.C:
			remaining := time.Until(start.Add(time.Duration(last.Load()) + idle))
			if remaining <= 0 {
				expired = true
				break wait
			}
			timer.Reset(remaining)
		}
	}
	_ = client.Close()
	_ = upstream.Close()
	if expired {
		first = <-done
		first.Err = os.ErrDeadlineExceeded
	}
	return [2]Transfer{first, <-done}
}

// writeAll gives each write its own deadline so a stalled receiver cannot hold
// the tunnel open while the other direction remains active.
func writeAll(dst net.Conn, data []byte, idle time.Duration) (int, error) {
	total := 0
	for total < len(data) {
		_ = dst.SetWriteDeadline(time.Now().Add(idle))
		n, err := dst.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}
