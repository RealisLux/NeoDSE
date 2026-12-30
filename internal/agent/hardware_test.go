// File purpose: Verifies hardware-operation allowlists without invoking unsafe commands.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/RealisLux/NeoDSE/internal/cec"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/settings"
)

// diagnosticCECAdapter isolates adapter configuration and command failures.
// Unused operations panic through the embedded interface to detect extra I/O.
type diagnosticCECAdapter struct {
	cecAdapter
	configureErr error
	commandErr   error
	statusErr    error
	power        cec.PowerStatus
	audioSystem  bool
	modeErr      error
	keys         []string
	logger       func(string, ...any)
}

// ConfigurePlayback returns the simulated adapter configuration outcome.
func (device *diagnosticCECAdapter) ConfigurePlayback(string) error { return device.configureErr }

// Description identifies the isolated adapter in receipts and logs.
func (device *diagnosticCECAdapter) Description() string {
	return "device=/dev/cec1 driver=test adapter=test initiator=4"
}

// SetDebugLogger captures the logger installed by the agent.
func (device *diagnosticCECAdapter) SetDebugLogger(logger func(string, ...any)) {
	device.logger = logger
}

func (device *diagnosticCECAdapter) SystemAudioMode() (bool, error) {
	return device.audioSystem, device.modeErr
}

// ImageViewOn returns the simulated wake-up transmission outcome.
func (device *diagnosticCECAdapter) ImageViewOn(uint8) error { return device.commandErr }

func (device *diagnosticCECAdapter) ToggleMute(target uint8) error {
	device.keys = append(device.keys, fmt.Sprintf("mute:%d", target))
	return device.commandErr
}

func (device *diagnosticCECAdapter) VolumeUp(target uint8) error {
	device.keys = append(device.keys, fmt.Sprintf("up:%d", target))
	return device.commandErr
}

func (device *diagnosticCECAdapter) VolumeDown(target uint8) error {
	device.keys = append(device.keys, fmt.Sprintf("down:%d", target))
	return device.commandErr
}

// PowerStatus returns the simulated display observation.
func (device *diagnosticCECAdapter) PowerStatus(uint8) (cec.PowerStatus, error) {
	return device.power, device.statusErr
}

// captureCECLogs redirects the normal service logger for a synchronous test.
func captureCECLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &output
}

// TestCECCommandDiagnostics covers sent, rejected and unavailable-adapter paths
// at each diagnostic level without changing the reported command outcome.
func TestCECCommandDiagnostics(t *testing.T) {
	for _, level := range []string{"info", "verbose", "debug"} {
		for _, outcome := range []string{"sent", "transmission failed", "configuration failed", "disabled"} {
			t.Run(level+"/"+outcome, func(t *testing.T) {
				output := captureCECLogs(t)
				device := &diagnosticCECAdapter{}
				if outcome == "transmission failed" {
					device.commandErr = cec.ErrNotAcknowledged
				}
				if outcome == "configuration failed" {
					device.configureErr = cec.ErrAdapterBusy
				}
				agent := &Agent{cecDevice: device}
				agent.live.Store(&settings.Snapshot{Values: settings.Values{CEC: outcome != "disabled", Adapter: "cec1", LogLevel: level}})
				_, err := agent.controlDisplay(instruction.DisplayOn)
				if (err == nil) != (outcome == "sent") {
					t.Fatalf("outcome=%s error=%v", outcome, err)
				}
				if level == "info" {
					if output.Len() != 0 {
						t.Fatalf("info emitted CEC diagnostics: %s", output.String())
					}
					return
				}
				result := "result=failed"
				if outcome == "sent" {
					result = "result=sent"
				}
				for _, want := range []string{"HDMI-CEC display action=on", result, "device=/dev/cec1", "duration="} {
					if !strings.Contains(output.String(), want) {
						t.Fatalf("missing %q in %s", want, output.String())
					}
				}
				if err != nil && !strings.Contains(output.String(), err.Error()) {
					t.Fatalf("missing failure reason: %s", output.String())
				}
				if outcome == "sent" && !strings.Contains(output.String(), "initiator=4") {
					t.Fatalf("missing adapter diagnostics: %s", output.String())
				}
				if (device.logger != nil) != (level == "debug" && outcome != "disabled") {
					t.Fatal("CEC frame logger does not match debug mode")
				}
			})
		}
	}
}

// TestCECAudioRouting changes the speaker selection without reopening the adapter.
func TestCECAudioRouting(t *testing.T) {
	output := captureCECLogs(t)
	device := &diagnosticCECAdapter{}
	agent := &Agent{cecDevice: device, verbose: true}
	agent.live.Store(&settings.Snapshot{Values: settings.Values{CEC: true, Adapter: "cec1"}})
	for _, step := range []struct {
		action           instruction.DisplayOperation
		active           bool
		modeErr, sendErr error
		wantKey          string
	}{
		{instruction.DisplayVolumeUp, false, nil, nil, "up:0"},
		{instruction.DisplayVolumeDown, true, nil, nil, "down:5"},
		{instruction.DisplayMute, true, nil, cec.ErrNotAcknowledged, "mute:5"},
		{instruction.DisplayMute, false, nil, nil, "mute:0"},
		{instruction.DisplayVolumeUp, false, cec.ErrReplyTimeout, nil, ""},
		{instruction.DisplayMute, false, cec.ErrFeatureAbort, nil, ""},
		{instruction.DisplayVolumeDown, false, cec.ErrAdapterBusy, nil, ""},
		{instruction.DisplayVolumeUp, true, nil, nil, "up:5"},
	} {
		device.audioSystem, device.modeErr, device.commandErr = step.active, step.modeErr, step.sendErr
		device.keys = nil
		result, err := agent.executeCommand(instruction.NewCommand(instruction.DisplayCommand{Operation: step.action}))
		wantErr := step.modeErr
		if wantErr == nil {
			wantErr = step.sendErr
		}
		if !errors.Is(err, wantErr) || strings.Join(device.keys, ",") != step.wantKey || result.value != "" {
			t.Fatalf("%+v: keys=%v result=%+v error=%v", step, device.keys, result, err)
		}
		_, target, _ := strings.Cut(step.wantKey, ":")
		if step.wantKey != "" && !strings.Contains(result.details, "audio_target="+target) {
			t.Fatalf("missing target in details: %q", result.details)
		}
	}
	for _, want := range []string{"action=mute result=failed", "audio_target=0", "audio_target=5", "system audio mode"} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %q in %s", want, output.String())
		}
	}
}

// TestCECPowerDiagnostics logs first observations, transitions and failures in
// verbose mode while reserving unchanged probes for debug and respecting cadence.
func TestCECPowerDiagnostics(t *testing.T) {
	output := captureCECLogs(t)
	device := &diagnosticCECAdapter{power: cec.PowerStandby}
	agent := &Agent{cecDevice: device, verbose: true}
	agent.live.Store(&settings.Snapshot{Values: settings.Values{CEC: true, Adapter: "cec1"}})
	agent.refreshCECStatusIfDue()
	if !strings.Contains(output.String(), "previous=unknown current=standby") {
		t.Fatalf("missing first observation: %s", output.String())
	}
	output.Reset()
	device.power = cec.PowerOn
	agent.refreshCECStatusIfDue()
	if output.Len() != 0 {
		t.Fatal("probe ignored its polling interval")
	}
	agent.cecCheckedAt = time.Now().Add(-2 * cecStatusPollInterval)
	agent.refreshCECStatusIfDue()
	if !strings.Contains(output.String(), "previous=standby current=on") {
		t.Fatalf("missing power transition: %s", output.String())
	}
	output.Reset()
	agent.cecCheckedAt = time.Now().Add(-2 * cecStatusPollInterval)
	agent.refreshCECStatusIfDue()
	if output.Len() != 0 {
		t.Fatal("unchanged status flooded verbose logs")
	}
	agent.debug = true
	agent.cecCheckedAt = time.Now().Add(-2 * cecStatusPollInterval)
	agent.refreshCECStatusIfDue()
	if !strings.Contains(output.String(), "power status unchanged=on") {
		t.Fatalf("debug omitted successful probe: %s", output.String())
	}
	output.Reset()
	device.statusErr = cec.ErrReplyTimeout
	agent.cecCheckedAt = time.Now().Add(-2 * cecStatusPollInterval)
	agent.refreshCECStatusIfDue()
	if !strings.Contains(output.String(), "status probe failed") || !strings.Contains(output.String(), cec.ErrReplyTimeout.Error()) {
		t.Fatalf("missing probe failure: %s", output.String())
	}
}

// TestHardwareHelpersRejectUnknownCommandsBeforeExecution verifies hardware helpers reject unknown commands before execution.
func TestHardwareHelpersRejectUnknownCommandsBeforeExecution(t *testing.T) {
	if err := (&Agent{}).playSound("status"); err == nil {
		t.Fatal("arbitrary sound profile was accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := (&Agent{ctx: ctx}).playSound("info"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled playback: %v", err)
	}
}

// TestEncodeATCommandMapsStructuredActions verifies every typed serial action mapping.
func TestEncodeATCommandMapsStructuredActions(t *testing.T) {
	tests := []struct {
		action instruction.SerialCommand
		want   string
	}{
		{instruction.SerialCommand{Command: instruction.SerialBeacon, State: instruction.PeripheralOn}, "AT+BEACON=ON\r\n"},
		{instruction.SerialCommand{Command: instruction.SerialBeacon, State: instruction.PeripheralBlink, PeriodMS: 500}, "AT+BEACON=BLINK,500\r\n"},
		{instruction.SerialCommand{Command: instruction.SerialBuzzer, State: instruction.PeripheralOff}, "AT+BUZZER=OFF\r\n"},
		{instruction.SerialCommand{Command: instruction.SerialRelay, State: instruction.PeripheralOn, RelayID: 2}, "AT+RELAY=2,ON\r\n"},
		{instruction.SerialCommand{Command: instruction.SerialInfo}, "AT+INFO?\r\n"},
		{instruction.SerialCommand{Command: instruction.SerialStatus}, "AT+STATUS?\r\n"},
	}
	for _, test := range tests {
		got, err := encodeATCommand(test.action)
		if err != nil || got != test.want {
			t.Fatalf("encodeATCommand(%+v) = %q, %v; want %q", test.action, got, err, test.want)
		}
	}
}

// TestATResponseParserHandlesPartialReadsAndTerminalErrors verifies bounded response framing.
func TestATResponseParserHandlesPartialReadsAndTerminalErrors(t *testing.T) {
	response, err := readATResponse(iotest.OneByteReader(strings.NewReader("+STATUS:BEACON=BLINK,500\r\nOK\r\n")), time.Second)
	if err != nil || len(response.Data) != 1 || response.Data[0] != "+STATUS:BEACON=BLINK,500" || response.Error != "" {
		t.Fatalf("response=%+v error=%v", response, err)
	}
	response, err = readATResponse(strings.NewReader("ERROR:INVALID_ARGUMENT\r\n"), time.Second)
	if err != nil || response.Error != "INVALID_ARGUMENT" {
		t.Fatalf("error response=%+v error=%v", response, err)
	}
	if _, err := readATResponse(strings.NewReader("\r\n"), time.Second); err == nil {
		t.Fatal("empty response line was accepted")
	}
}

// TestDisplayCommandReportsHardwareFailure verifies CEC failures belong to the transient command.
func TestDisplayCommandReportsHardwareFailure(t *testing.T) {
	agent := &Agent{displayController: func(instruction.DisplayOperation) error { return errors.New("CEC unavailable") }}
	if _, err := agent.executeCommand(instruction.NewCommand(instruction.DisplayCommand{Operation: instruction.DisplayOn})); err == nil {
		t.Fatal("display command unexpectedly succeeded")
	}
}

// TestCECActionsDoNotReplaceObservations simulates a TV that acknowledges a
// wake command but remains in standby, then stops replying to power probes.
func TestCECActionsDoNotReplaceObservations(t *testing.T) {
	device := &diagnosticCECAdapter{power: cec.PowerStandby}
	agent := &Agent{cecDevice: device}
	agent.live.Store(&settings.Snapshot{Values: settings.Values{CEC: true, Adapter: "cec1"}})
	agent.refreshCECStatusIfDue()
	action := func(op instruction.DisplayOperation) {
		t.Helper()
		result, err := agent.executeCommand(instruction.NewCommand(instruction.DisplayCommand{Operation: op}))
		if err != nil || result.value != "" {
			t.Fatalf("%s result=%+v error=%v", op, result, err)
		}
	}
	_, _, before := agent.currentCECStatus()
	action(instruction.DisplayOn)
	if power, _, checked := agent.currentCECStatus(); power != "standby" || checked != before {
		t.Fatal("successful transmission changed the last observation")
	}
	agent.refreshCECStatusIfDue()
	power, _, after := agent.currentCECStatus()
	if power != "standby" || !after.After(before) {
		t.Fatal("next heartbeat did not verify actual standby state")
	}
	device.statusErr = cec.ErrReplyTimeout
	action(instruction.DisplayMute)
	agent.refreshCECStatusIfDue()
	if power, _, checked := agent.currentCECStatus(); power != "standby" || checked != after {
		t.Fatal("mute changed the last observation")
	}
	action(instruction.DisplayOn)
	agent.refreshCECStatusIfDue()
	if power, _, checked := agent.currentCECStatus(); power != "unknown" || !checked.After(after) {
		t.Fatal("failed probe did not report unknown power")
	}
}
