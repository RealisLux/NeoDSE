// File purpose: Issues and consumes one-use credentials for Weston's local PAM authentication.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/peercred"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

const (
	vncAuthSocketPath = wire.VNCAuthSocketPath
	vncCredentialTTL  = 30 * time.Second
	vncTokenMaxBytes  = wire.MaxVNCTokenBytes
	vncAuthRetryDelay = time.Second
)

// startVNCAuthSupervisor keeps the local PAM authority available across
// transient runtime-directory and startup-order failures.
func (a *Agent) startVNCAuthSupervisor(ctx context.Context) {
	err := a.startVNCAuth(ctx)
	if err == nil {
		return
	}
	a.infof("! VNC authentication service unavailable; retrying: %v", err)
	a.workers.Go(func() {
		ticker := time.NewTicker(vncAuthRetryDelay)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := a.startVNCAuth(ctx); err == nil {
					a.infof("| VNC authentication service is ready")
					return
				}
			}
		}
	})
}

// startVNCAuth creates the protected Unix listener and starts its lifecycle workers.
func (a *Agent) startVNCAuth(ctx context.Context) error {
	uiAccount, err := user.Lookup("neodse-ui")
	if err != nil {
		return err
	}
	parsedUID, err := strconv.ParseUint(uiAccount.Uid, 10, 32)
	if err != nil {
		return err
	}
	uiUID := uint32(parsedUID)
	ipcGroup, err := user.LookupGroup("neodse-ipc")
	if err != nil {
		return err
	}
	ipcGID, err := strconv.Atoi(ipcGroup.Gid)
	if err != nil {
		return err
	}
	_ = os.Remove(vncAuthSocketPath)
	listener, err := net.Listen("unix", vncAuthSocketPath)
	if err != nil {
		return err
	}
	if err = os.Chown(vncAuthSocketPath, -1, ipcGID); err == nil {
		err = os.Chmod(vncAuthSocketPath, 0o660) // #nosec G302 -- EXC-VNC-AUTH-SOCKET-GROUP: the authenticated PAM helper requires group access.
	}
	if err != nil {
		_ = listener.Close()
		_ = os.Remove(vncAuthSocketPath)
		return err
	}
	a.displayMu.Lock()
	a.vncAuthReady = true
	a.displayMu.Unlock()
	a.workers.Go(func() {
		<-ctx.Done()
		a.displayMu.Lock()
		a.vncAuthReady = false
		a.display.token = ""
		a.displayMu.Unlock()
		_ = listener.Close()
		_ = os.Remove(vncAuthSocketPath)
	})
	a.workers.Go(func() { a.serveVNCAuth(listener, uiUID) })
	return nil
}

// serveVNCAuth serializes short authentication requests on the local authority socket.
func (a *Agent) serveVNCAuth(listener net.Listener, allowedUID uint32) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				a.verbosef("! VNC authentication socket: %v", err)
			}
			return
		}
		a.handleVNCAuthConnection(connection, allowedUID)
	}
}

// handleVNCAuthConnection validates the peer UID and consumes at most one token.
func (a *Agent) handleVNCAuthConnection(connection net.Conn, allowedUID uint32) {
	defer connection.Close()
	if !peercred.Matches(connection, allowedUID) {
		return
	}
	_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReaderSize(io.LimitReader(connection, vncTokenMaxBytes+2), vncTokenMaxBytes+2)
	token, err := reader.ReadString('\n')
	if err != nil || len(token) > vncTokenMaxBytes+1 {
		return
	}
	token = strings.TrimSuffix(token, "\n")
	if a.consumeVNCCredential(token) {
		_, _ = connection.Write([]byte{1})
		return
	}
	_, _ = connection.Write([]byte{0})
}

// A new preparation replaces any unused credential, never an active capture.
func (a *Agent) prepareVNCCredential(streamID string) (string, error) {
	a.displayMu.Lock()
	defer a.displayMu.Unlock()
	if !a.vncAuthReady || a.display.conn != nil || streamID == "" {
		return "", errors.New("VNC authentication unavailable")
	}
	a.display = displayStream{id: streamID, token: identity.RandomHex(32), expires: time.Now().Add(vncCredentialTTL)}
	return a.display.token, nil
}

// Check and consume the one-use token under the lock that owns the viewer.
func (a *Agent) consumeVNCCredential(token string) bool {
	a.displayMu.Lock()
	defer a.displayMu.Unlock()
	d := &a.display
	if !a.vncAuthReady || d.conn == nil || d.token == "" || !time.Now().Before(d.expires) ||
		subtle.ConstantTimeCompare([]byte(token), []byte(d.token)) != 1 {
		return false
	}
	d.token = ""
	return true
}
