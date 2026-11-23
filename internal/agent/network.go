// File purpose: Discovers WireGuard connectivity and reports volatile connection status to the UI.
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

// isWireGuardInterface reports whether a network interface is the configured tunnel.
func (a *Agent) isWireGuardInterface(name string) bool {
	return name == a.config.Agent.WireGuardInterface
}

// addresses reads one interface snapshot for the renderer's LAN and tunnel addresses.
func (a *Agent) addresses() (lan, tunnel string) {
	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if a.isWireGuardInterface(iface.Name) {
			tunnel = firstIPv4Address(iface)
		} else if lan == "" && iface.Flags&net.FlagLoopback == 0 {
			lan = firstIPv4Address(iface)
		}
	}
	return lan, tunnel
}

// sendUIStatus publishes bounded volatile connectivity details to the UI.
func (a *Agent) sendUIStatus(stage, severity, message string) error {
	lan, tunnel := a.addresses()
	return a.sendUICommand(uiStatusRequest{
		Command: "status", AgentName: a.config.Agent.ID, FriendlyName: a.config.Agent.FriendlyName,
		AgentIP: lan, TunnelIP: tunnel,
		Stage: stage, Severity: severity, Message: message,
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
