// File purpose: Starts the NeoDSE controller with secure logging and cancellation.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// The neodse-server command is the controller. It serves the management API
// and dashboard, owns the controller database, and provides the root
// maintenance commands.
package main

import (
	"syscall"

	"github.com/RealisLux/NeoDSE/internal/cli"
	"github.com/RealisLux/NeoDSE/internal/server"
)

// main runs the controller until SIGINT or SIGTERM.
func main() {
	// SQLite creates journal files using the process umask, including for root maintenance.
	syscall.Umask(0o077)
	cli.Main("neodse-server", server.Run)
}
