// File purpose: Verifies controller maintenance command validation.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
)

// TestCanceledProvisionCommandDoesNotStart rejects canceled controller
// maintenance before parsing configuration or opening its authority store.
func TestCanceledProvisionCommandDoesNotStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runProvisionCommand(ctx, []string{"approve-agent"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled controller provisioning error=%v", err)
	}
}

// TestMaintenanceCommandsRequireRoot names the command and the missing
// privilege before a command reads protected files or the unlock socket.
func TestMaintenanceCommandsRequireRoot(t *testing.T) {
	if err := requireRoot(0, "unlock"); err != nil {
		t.Fatalf("root was refused: %v", err)
	}
	if err := requireRoot(1000, "unlock"); err == nil || err.Error() != "neodse-server unlock must run as root; run it with sudo" {
		t.Fatalf("unprivileged caller error = %v", err)
	}
	// The dispatcher applies the check first. Root reaches the command's own
	// argument validation instead, which fails before any side effect.
	want := "unlock accepts no positional arguments"
	if os.Geteuid() != 0 {
		want = "neodse-server unlock must run as root"
	}
	if err := runProvisionCommand(context.Background(), []string{"unlock", "unexpected"}); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("dispatch error = %v, want %q", err, want)
	}
}

// TestUsageListsMaintenanceCommands keeps every documented root command
// discoverable from neodse-server --help.
func TestUsageListsMaintenanceCommands(t *testing.T) {
	var output strings.Builder
	flags := flag.NewFlagSet("neodse-server", flag.ContinueOnError)
	flags.SetOutput(&output)
	writeServerUsage(flags)
	for _, name := range []string{"bootstrap", "unlock", "change-passphrase", "approve-agent", "remove-agent", "recover-admin", "renew-certificate"} {
		if !isProvisionCommand(name) || !strings.Contains(output.String(), "\n  "+name+" ") {
			t.Errorf("command %s is not dispatched or not listed in:\n%s", name, output.String())
		}
	}
	if isProvisionCommand("--config") {
		t.Fatal("a service flag was treated as a maintenance command")
	}
}

// TestServerCommandsRejectUnexpectedArguments prevents misspelled subcommands
// and flags after a stray argument from silently starting or changing services.
func TestServerCommandsRejectUnexpectedArguments(t *testing.T) {
	for _, args := range [][]string{{"unexpected"}, {"unexpected", "--config", "/not-used.yaml"}, {"sensitive-accidental-argument"}} {
		for name, parse := range map[string]func([]string) error{
			"server": func(args []string) error {
				_, err := parseServerRunOptions(args)
				return err
			},
			"bootstrap": func(args []string) error {
				_, err := parseBootstrapOptions(args)
				return err
			},
			"renew-certificate": renewServerCertificate,
			"recover-admin": func(args []string) error {
				return recoverAdministrator(context.Background(), args)
			},
			"approve-agent": func(args []string) error {
				return manageDevice(context.Background(), true, args)
			},
			"unlock": func(args []string) error {
				return unlockController(context.Background(), args)
			},
			"change-passphrase": func(args []string) error {
				return changeDatabasePassphrase(context.Background(), args)
			},
		} {
			t.Run(name+"/"+strings.Join(args, "_"), func(t *testing.T) {
				err := parse(args)
				if err == nil || !strings.Contains(err.Error(), "positional arguments") {
					t.Fatalf("arguments %q were not rejected before accessing service state: %v", args, err)
				}
				if strings.Contains(err.Error(), "sensitive-accidental-argument") {
					t.Fatal("argument rejection exposed an accidental secret")
				}
			})
		}
	}
}

func TestDeviceMaintenanceRequiresTenant(t *testing.T) {
	for _, tenant := range []string{"", "all", "invalid"} {
		for _, approve := range []bool{true, false} {
			args := []string{"--tenant", tenant}
			if approve {
				args = append(args, "--replace")
			}
			args = append(args, "display")
			if err := manageDevice(t.Context(), approve, args); err == nil || !strings.Contains(err.Error(), "--tenant") {
				t.Fatalf("approve=%t tenant=%q: %v", approve, tenant, err)
			}
		}
	}
}
