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

// Commands lists the root subcommands in help order.
type Commands []struct{ Name, Summary string }

func (commands Commands) Contains(name string) bool {
	for _, cmd := range commands {
		if cmd.Name == name {
			return true
		}
	}
	return false
}

func (commands Commands) Usage(flags *flag.FlagSet) {
	out, name := flags.Output(), flags.Name()
	fmt.Fprintf(out, "Usage: %s [--config PATH] [--verbose | --debug]\n       %s COMMAND [OPTIONS]\n\nService options:\n", name, name)
	flags.PrintDefaults()
	fmt.Fprintln(out, "\nCommands, run as root:")
	for _, cmd := range commands {
		fmt.Fprintf(out, "  %-18s %s\n", cmd.Name, cmd.Summary)
	}
	fmt.Fprintf(out, "\nRun %s COMMAND --help for the options of a command.\n", name)
}

type Options struct {
	ConfigPath     string
	Verbose, Debug bool
}

// LogLevel permits flags to increase the configured verbosity.
func (o Options) LogLevel(configured string) string {
	if o.Debug || configured == "debug" {
		return "debug"
	}
	if o.Verbose {
		return "verbose"
	}
	return configured
}

func Parse(name, path string, args []string, commands Commands) (Options, error) {
	var opts Options
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.StringVar(&opts.ConfigPath, "config", path, "path to the YAML configuration")
	flags.BoolVar(&opts.Verbose, "verbose", false, "log operation summaries")
	flags.BoolVar(&opts.Debug, "debug", false, "enable diagnostic logging")
	if len(commands) > 0 {
		flags.Usage = func() { commands.Usage(flags) }
	}
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	// A misplaced positional argument may contain a secret.
	if flags.NArg() != 0 {
		return opts, fmt.Errorf("%s does not accept positional arguments; run %s --help", name, name)
	}
	return opts, nil
}
