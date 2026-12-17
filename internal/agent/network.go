// File purpose: Discovers network addresses and reports connection status to the UI.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"net"
	"os"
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

// sendUIStatus publishes bounded volatile connectivity details to the UI.
func (a *Agent) sendUIStatus(stage, severity, message string) error {
	return a.sendUICommand(uiStatusRequest{
		Command: "status", AgentName: a.config.Agent.ID, FriendlyName: a.operational().Agent.FriendlyName,
		AgentIP: lanAddress(),
		Stage:   stage, Severity: severity, Message: message,
	})
}

// updateControlConnectionStatus refreshes the UI indicator without persisting it.
func (a *Agent) updateControlConnectionStatus() {
	if _, err := os.Stat(a.config.Agent.UISocket); err != nil {
		return
	}
	stage, severity, message := "connecting_control", "info", "Connecting to the control server"
	if a.transportConnected.Load() {
		stage, severity, message = "waiting_for_playlist", "success", "Connected to the control server; waiting for playlist configuration"
	} else if a.transportConnectedOnce.Load() {
		stage, severity, message = "connection_lost", "critical", "Control server connection lost — reconnecting in the background"
	}
	if err := a.sendUIStatus(stage, severity, message); err != nil {
		a.verbosef("! Could not update UI connection status: %v", err)
	}
}
