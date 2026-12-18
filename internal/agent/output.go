// File purpose: Reconciles controller-managed output settings with the local Weston service.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/RealisLux/NeoDSE/internal/provisioning"
	"github.com/RealisLux/NeoDSE/internal/regularfile"
	"github.com/RealisLux/NeoDSE/internal/settings"
)

// The compositor reads two validated fields as data, never as environment or shell code.
func outputRequest(v settings.Values) string {
	scale, _ := v.OutputScale()
	return fmt.Sprintf("%d %s\n", scale, v.WestonTransform)
}

func (a *Agent) outputRecord(status string) string {
	data, _ := regularfile.Read(filepath.Join(filepath.Dir(a.config.Agent.UISocket), "weston.ini."+status), 64, nil)
	return string(data)
}

func (a *Agent) stagedOutput() (string, error) {
	data, err := regularfile.Read(filepath.Join(a.outputDir, "request"), 64, nil)
	if errors.Is(err, os.ErrNotExist) {
		// Before the agent has published a request Weston starts at 1×, unrotated.
		if active := a.outputRecord("active"); active != "" && active != outputRequest(settings.Defaults()) {
			// Restore a lost request even if the current mode is already correct.
			return "", nil
		}
		return outputRequest(settings.Defaults()), nil
	}
	return string(data), err
}

func (a *Agent) outputChangeNeeded() bool {
	if a.outputDir == "" {
		return false
	}
	staged, err := a.stagedOutput()
	return err != nil || staged != outputRequest(a.live.Load().snapshot.Values)
}

// Record the attempt before exiting. The request survives an automatic service
// restart, so a compositor failure cannot repeatedly terminate the agent.
func (a *Agent) stageOutput() bool {
	if a.outputDir == "" {
		return false
	}
	target := outputRequest(a.live.Load().snapshot.Values)
	staged, err := a.stagedOutput()
	if err != nil || staged == target {
		return false
	}
	if !a.writeOutput(target) {
		return false
	}
	// Restart once to clear a quarantined request when selecting the safe mode.
	if a.outputRecord("active") == target && a.outputRecord("failed") == "" {
		return false
	}
	a.infof("| Restarting Weston to apply display output")
	return true
}

func (a *Agent) writeOutput(target string) bool {
	if data, err := regularfile.Read(filepath.Join(a.outputDir, "request"), 64, nil); err == nil && string(data) == target {
		return true
	}
	if err := provisioning.AtomicWriteOwned(filepath.Join(a.outputDir, "request"), []byte(target), 0644, os.Geteuid(), os.Getegid()); err != nil {
		a.outputWriteFailed.Store(true)
		a.infof("! Unable to stage Weston output: %v", err)
		return false
	}
	a.outputWriteFailed.Store(false)
	return true
}

func (a *Agent) outputIssue(v settings.Values) string {
	target := outputRequest(v)
	if a.outputDir == "" {
		if target != outputRequest(settings.Defaults()) {
			return "Weston service integration unavailable"
		}
		return ""
	}
	staged, err := a.stagedOutput()
	if err != nil {
		return "Cannot read Weston request"
	}
	if staged != target {
		if a.outputWriteFailed.Load() {
			return "Cannot write Weston request"
		}
		return "Weston output pending"
	}
	switch a.outputRecord("active") {
	case target:
		return ""
	case "":
		return "Waiting for Weston"
	default:
		if a.outputRecord("failed") == target {
			return "Weston startup failed, using 1× and normal rotation"
		}
		return "Weston output differs from requested settings"
	}
}
