// File purpose: Runs one NeoDSE service process with redacting logs and signal cancellation.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/RealisLux/NeoDSE/internal/logging"
)

// Service runs one NeoDSE service with its command-line arguments and build version until ctx is cancelled.
type Service func(ctx context.Context, args []string, version string) error

// ExitStatus lets a service request a specific process status after cleanup.
// Only a direct return value is honored, never a child process's exit error.
type ExitStatus int

func (s ExitStatus) Error() string { return fmt.Sprintf("service requested exit status %d", s) }

// Main configures the redacting logger and runs serve until SIGINT or SIGTERM.
// Ordinary failures are logged and exit with status 1.
func Main(name string, serve Service) {
	logging.Configure()
	if err := runService(context.Background(), name, Version, os.Args[1:], os.Stdout, serve); err != nil {
		if status, ok := err.(ExitStatus); ok {
			os.Exit(int(status))
		}
		log.Fatal(err)
	}
}

// runService answers --version without side effects, otherwise runs serve
// until SIGINT or SIGTERM. A --help request is not a failure.
func runService(ctx context.Context, name, version string, args []string, output io.Writer, serve Service) error {
	if WriteVersion(output, name, version, args) {
		return nil
	}
	if err := DisableProcessDumping(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, args, version); err != nil && !errors.Is(err, flag.ErrHelp) {
		return err
	}
	return nil
}
