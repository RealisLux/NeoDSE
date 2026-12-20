// File purpose: Reads only the three display services in the isolated diagnostics helper.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/RealisLux/NeoDSE/internal/logging"
	"github.com/RealisLux/NeoDSE/internal/protocol"
)

// The socket unit grants the helper journal access. No path, argument,
// service selector or environment variable is supplied by the remote viewer.
func streamJournal(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	go func() {
		// EOF or any unexpected input ends the read-only connection.
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		cancel()
	}()
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--no-pager", "--quiet", "--follow", "--lines=500", "--since=-24h",
		"--output=json", "--output-fields=MESSAGE,PRIORITY,_SYSTEMD_UNIT",
		"_SYSTEMD_UNIT=neodse-agent.service", "_SYSTEMD_UNIT=neodse-ui.service", "_SYSTEMD_UNIT=neodse-weston.service")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	if _, err = io.WriteString(os.Stdout, "ready\n"); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdout)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		entry, ok := journalEntry(scanner.Bytes())
		if ok {
			if err = enc.Encode(entry); err != nil {
				return err
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return errors.New("display journal reader stopped")
}

var agentTimestamp = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} `)

func journalEntry(line []byte) (protocol.LogEntry, bool) {
	var row struct {
		Unit     string `json:"_SYSTEMD_UNIT"`
		Time     string `json:"__REALTIME_TIMESTAMP"`
		Priority string `json:"PRIORITY"`
		Message  string `json:"MESSAGE"`
	}
	var entry protocol.LogEntry
	if json.Unmarshal(line, &row) != nil {
		return entry, false
	}
	switch row.Unit {
	case "neodse-agent.service":
		entry.Service = "agent"
	case "neodse-ui.service":
		entry.Service = "gtk"
	case "neodse-weston.service":
		entry.Service = "weston"
	default:
		return entry, false
	}
	stamp, err := strconv.ParseInt(row.Time, 10, 64)
	if err != nil {
		return entry, false
	}
	entry.Time = stamp
	if entry.Service == "agent" {
		row.Message = agentTimestamp.ReplaceAllString(row.Message, "")
	}
	entry.Message = logging.DiagnosticMessage(row.Message)
	// Service stdout/stderr often has the default priority even for failures.
	lower := strings.ToLower(entry.Message)
	switch {
	case row.Priority == "0" || row.Priority == "1" || row.Priority == "2" || row.Priority == "3" || strings.Contains(lower, "error:") || strings.Contains(lower, "failed") || strings.Contains(lower, "critical:"):
		entry.Level = "error"
	case row.Priority == "4" || strings.Contains(lower, "warning") || strings.Contains(lower, "! ") || strings.Contains(lower, "warn:"):
		entry.Level = "warning"
	case row.Priority == "7" || strings.Contains(lower, "debug:"):
		entry.Level = "debug"
	default:
		entry.Level = "info"
	}
	return entry, entry.Valid()
}
