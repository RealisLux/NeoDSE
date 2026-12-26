// File purpose: Discovers network addresses and reports connection status to the UI.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"net"
	"os"
	"strings"
)

// firstIPv4Address returns the first usable IPv4 address assigned to an interface.
func firstIPv4Address(iface net.Interface) string {
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.To4() != nil && !ip.IsLoopback() {
			return ip.String()
		}
	}
	return ""
}

// lanAddress reports the first active non-loopback IPv4 address.
func lanAddress() string {
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			if ip := firstIPv4Address(iface); ip != "" {
				return ip
			}
		}
	}
	return ""
}

// connectionStatus keeps the optional corner label separate from the device
// name shown on the waiting screen, including during cached startup.
func (a *Agent) connectionStatus(stage, severity, message string) uiStatusRequest {
	friendly := strings.TrimSpace(a.operational().Agent.FriendlyName)
	name := friendly
	if name == "" {
		name = hostname()
	}
	return uiStatusRequest{
		Command: "status", AgentName: name, FriendlyName: friendly, AgentIP: lanAddress(),
		ProxyFailed: a.proxyRelayFailed.Load(), Stage: stage, Severity: severity, Message: message,
	}
}

// updateControlConnectionStatus acknowledges the complete connection state per
// renderer socket. An ambiguous failure must be retried even if the state reverts.
func (a *Agent) updateControlConnectionStatus() {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	socket, err := os.Stat(a.config.Agent.UISocket)
	if err != nil {
		a.statusSocket = nil
		return
	}
	stage, severity, message := "connecting_control", "info", "Connecting to the control server"
	if a.transportConnected.Load() {
		stage, severity, message = "waiting_for_playlist", "success", "Connected to the control server; waiting for playlist configuration"
	} else if a.transportConnectedOnce.Load() {
		stage, severity, message = "connection_lost", "critical", "Control server connection lost — reconnecting in the background"
	}
	status := a.connectionStatus(stage, severity, message)
	if status == a.statusAck && sameRendererSocket(a.statusSocket, socket) {
		return
	}
	if err := a.sendUICommand(status); err != nil {
		a.statusSocket = nil
		a.verbosef("! Could not update UI connection status: %v", err)
		return
	}
	a.statusSocket, a.statusAck = socket, status
}
