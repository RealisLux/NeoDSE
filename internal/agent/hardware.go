// File purpose: Executes allowlisted CEC, audio, and serial operations through fixed local interfaces.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/RealisLux/NeoDSE/internal/cec"
	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/settings"
)

// cecAdapter is the local hardware boundary for CEC operations and diagnostics.
type cecAdapter interface {
	ConfigurePlayback(string) error
	Description() string
	Poll(uint8) (bool, error)
	ImageViewOn(uint8) error
	Standby(uint8) error
	ActiveSource() error
	PowerStatus(uint8) (cec.PowerStatus, error)
	ToggleMute(uint8) error
	VolumeUp(uint8) error
	VolumeDown(uint8) error
	SetAudioVolumeLevel(uint8, uint8) error
	SetDebugLogger(func(string, ...any))
	Close() error
}

// controlAudio maps one validated action to a complete CEC key press.
func (a *Agent) controlAudio(action string) (string, error) {
	return a.controlCECAudio("HDMI-CEC audio", " action="+action, func(device cecAdapter, target uint8) error {
		return executeCECAudioAction(device, target, action)
	})
}

// executeCECAudioAction maps one validated relative audio operation to CEC.
func executeCECAudioAction(device cecAdapter, target uint8, action string) error {
	switch action {
	case "mute":
		return device.ToggleMute(target)
	case "volup":
		return device.VolumeUp(target)
	case "voldown":
		return device.VolumeDown(target)
	default:
		return fmt.Errorf("unknown audio action=%s", action)
	}
}

// controlAudioVolume sends the CEC 2.0 absolute volume command.
func (a *Agent) controlAudioVolume(level uint8) (string, error) {
	return a.controlCECAudio("HDMI-CEC audio volume", fmt.Sprintf(" level=%d", level), func(device cecAdapter, target uint8) error {
		return device.SetAudioVolumeLevel(target, level)
	})
}

// controlCECAudio sends one audio operation to the detected audio endpoint and
// falls back to the TV when a separate Audio System does not acknowledge it.
// The details name the adapter and the target that received the operation.
func (a *Agent) controlCECAudio(operation, detail string, send func(cecAdapter, uint8) error) (details string, err error) {
	started := time.Now()
	defer func() { a.logCECOperation(operation+detail, started, details, err) }()
	if !a.operational().CEC.Enabled {
		return "", errors.New("HDMI-CEC is disabled in agent configuration")
	}
	a.cecMu.Lock()
	defer a.cecMu.Unlock()
	device, err := a.cecDeviceLocked(true)
	if err != nil {
		return "", fmt.Errorf("%s: %w", operation, err)
	}
	target, err := a.cecAudioTargetLocked(device)
	if err != nil {
		return device.Description(), fmt.Errorf("%s target: %w", operation, err)
	}
	err = send(device, target)
	if errors.Is(err, cec.ErrNotAcknowledged) && target == cec.LogicalAddressAudioSystem {
		a.verbosef("| HDMI-CEC audio fallback from=%d to=%d reason=%v", target, cec.LogicalAddressTV, err)
		target = cec.LogicalAddressTV
		a.cecAudioAddress = target
		a.cecAudioAddressKnown = true
		err = send(device, target)
	}
	details = fmt.Sprintf("%s audio_target=%d%s", device.Description(), target, detail)
	if err != nil {
		return details, fmt.Errorf("%s: %w", operation, err)
	}
	return details, nil
}

// controlDisplay maps a validated display state to fixed CEC operations.
func (a *Agent) controlDisplay(state instruction.DisplayOperation) (details string, err error) {
	started := time.Now()
	defer func() { a.logCECOperation("HDMI-CEC display action="+string(state), started, details, err) }()
	if !a.operational().CEC.Enabled {
		return "", errors.New("HDMI-CEC is disabled in agent configuration")
	}
	a.cecMu.Lock()
	defer a.cecMu.Unlock()
	requirePlayback := state != instruction.DisplayOn
	device, err := a.cecDeviceLocked(requirePlayback)
	if err != nil {
		return "", fmt.Errorf("HDMI-CEC: %w", err)
	}
	target := cec.LogicalAddressTV
	switch state {
	case instruction.DisplayOn:
		err = device.ImageViewOn(target)
	case instruction.DisplayOff:
		err = device.Standby(target)
	case instruction.DisplayActive:
		err = device.ActiveSource()
	default:
		return "", fmt.Errorf("unknown display state=%s", state)
	}
	details = device.Description()
	if err != nil {
		return details, fmt.Errorf("HDMI-CEC: %w", err)
	}
	return details, nil
}

// logCECOperation summarizes a hardware command without claiming that a sent
// command proves the display's physical state. Failures retain adapter details.
func (a *Agent) logCECOperation(operation string, started time.Time, details string, err error) {
	if err != nil {
		a.verbosef("! %s result=failed device=%s duration=%s details=%q error=%v", operation, a.operational().CEC.Device, time.Since(started), details, err)
		return
	}
	a.verbosef("| %s result=sent device=%s duration=%s details=%q", operation, a.operational().CEC.Device, time.Since(started), details)
}

// cecPowerStatus queries the configured display and returns a normalized state
// together with the bounded diagnostic output returned in the command receipt.
func (a *Agent) cecPowerStatus() (string, string, error) {
	if !a.operational().CEC.Enabled {
		return "unknown", "", errors.New("HDMI-CEC is disabled in agent configuration")
	}
	a.cecMu.Lock()
	defer a.cecMu.Unlock()
	device, err := a.cecDeviceLocked(true)
	if err != nil {
		return "unknown", "", fmt.Errorf("HDMI-CEC status: %w", err)
	}
	status, err := device.PowerStatus(cec.LogicalAddressTV)
	details := device.Description()
	if err != nil {
		return "unknown", details, fmt.Errorf("HDMI-CEC status: %w", err)
	}
	return status.String(), details, nil
}

// closeCEC releases the adapter after all workers stop.
func (a *Agent) closeCEC() {
	a.cecMu.Lock()
	defer a.cecMu.Unlock()
	if a.cecDevice != nil {
		_ = a.cecDevice.Close()
		a.cecDevice = nil
	}
}

// cecDeviceLocked opens and configures the adapter while the caller owns cecMu.
func (a *Agent) cecDeviceLocked(requirePlayback bool) (cecAdapter, error) {
	if !a.operational().CEC.Enabled {
		return nil, errors.New("HDMI-CEC disabled")
	}
	if a.cecDevice == nil {
		device, err := cec.Open(a.operational().CEC.Device)
		if err != nil {
			return nil, err
		}
		a.cecDevice = device
		a.cecAudioAddressKnown = false
	}
	if a.debug || a.operational().Agent.LogLevel == "debug" {
		a.cecDevice.SetDebugLogger(a.debugf)
	} else {
		a.cecDevice.SetDebugLogger(nil)
	}
	if err := a.cecDevice.ConfigurePlayback("NeoDSE"); err != nil {
		if requirePlayback || !errors.Is(err, cec.ErrNoPhysicalAddress) {
			return nil, err
		}
		a.debugf("| HDMI-CEC wake without physical address: %v", err)
	}
	return a.cecDevice, nil
}

// cecAudioTargetLocked prefers the standard Audio System address and falls back
// to the TV when no separate audio system acknowledges the polling message.
func (a *Agent) cecAudioTargetLocked(device cecAdapter) (uint8, error) {
	if a.cecAudioAddressKnown {
		return a.cecAudioAddress, nil
	}
	present, err := device.Poll(cec.LogicalAddressAudioSystem)
	if err != nil {
		return 0, err
	}
	a.cecAudioAddress = cec.LogicalAddressTV
	if present {
		a.cecAudioAddress = cec.LogicalAddressAudioSystem
	}
	a.cecAudioAddressKnown = true
	a.verbosef("| HDMI-CEC audio target=%d audio_system_present=%t", a.cecAudioAddress, present)
	return a.cecAudioAddress, nil
}

// Capture a bounded prefix and expose only recognized ALSA diagnostics.
type playerError struct{ buf bytes.Buffer }

func (w *playerError) Write(p []byte) (int, error) {
	_, _ = w.buf.Write(p[:min(len(p), 4096-w.buf.Len())])
	return len(p), nil
}

func (w *playerError) reason() string {
	for _, reason := range []string{"Permission denied", "Device or resource busy", "No such file or directory", "No such device", "Sample format non available", "Channels count non available", "Unknown PCM", "audio open error", "write error"} {
		if strings.Contains(w.buf.String(), reason) {
			return " (" + reason + ")"
		}
	}
	return ""
}

// playSound uses only packaged files or verified in-memory WAV data.
func (a *Agent) playSound(profile string) error {
	v := settings.Defaults()
	if active := a.live.Load(); active != nil {
		v = active.snapshot.Values
	}
	id := map[string]string{"info": v.Info, "warning": v.Warning, "critical": v.Critical}[profile]
	if id == "" {
		return errors.New("invalid sound profile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var data []byte
	if cache := a.sounds.Load(); cache != nil {
		data = cache.clips[id]
	}
	var cmd *exec.Cmd
	if data != nil {
		cmd = exec.CommandContext(ctx, "/usr/bin/aplay", "-t", "wav")
		cmd.Stdin = bytes.NewReader(data)
	} else {
		if settings.Custom(id) {
			id = profile
		}
		file := map[string]string{"info": "/usr/share/neodse/info.wav", "warning": "/usr/share/neodse/warning.wav", "critical": "/usr/share/neodse/critical.wav"}[id]
		if file == "" {
			return errors.New("invalid built-in sound")
		}
		// #nosec G204 -- EXC-AGENT-AUDIO-COMMAND: both executable and file are package constants.
		cmd = exec.CommandContext(ctx, "/usr/bin/aplay", "--", file)
	}
	var diagnostic playerError
	cmd.Stderr = &diagnostic
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sound %s: %w%s", profile, err, diagnostic.reason())
	}
	return nil
}

// writeSerial encodes one validated peripheral action, exchanges it with the device,
// and returns any query data. One locked transaction keeps responses paired with writes.
func (a *Agent) writeSerial(action instruction.SerialCommand) (string, error) {
	a.serialMu.Lock()
	defer a.serialMu.Unlock()
	serial := a.operational().Serial
	if !serial.Enabled {
		return "", errors.New("serial is disabled")
	}
	command, err := encodeATCommand(action)
	if err != nil {
		return "", err
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := time.Duration(serial.ResponseTimeoutMS) * time.Millisecond
	port, err := openSerialPort(ctx, serial.Port, serial.Baudrate, timeout)
	if err != nil {
		return "", fmt.Errorf("serial open: %w", err)
	}
	defer port.Close()

	a.debugf("| Serial port=%s command=%s", serial.Port, action.Command)

	message := []byte(command)
	for written := 0; written < len(message); {
		n, writeErr := port.Write(message[written:])
		if writeErr != nil {
			return "", fmt.Errorf("serial write: %w", writeErr)
		}
		if n < 1 {
			return "", errors.New("serial write made no progress")
		}
		written += n
	}
	response, err := readATResponse(port, timeout)
	if err != nil {
		return "", err
	}
	if response.Error != "" {
		return "", fmt.Errorf("serial device error: %s", response.Error)
	}
	return strings.Join(response.Data, "\n"), nil
}

// atResponse is the deterministic response grammar: optional data lines and a final OK,
// or a final ERROR[:reason].
type atResponse struct {
	Data  []string
	Error string
}

// encodeATCommand is deliberately small and maps only public, validated intent to AT text.
func encodeATCommand(action instruction.SerialCommand) (string, error) {
	if err := action.Validate(); err != nil {
		return "", fmt.Errorf("serial action: %w", err)
	}
	var command string
	switch action.Command {
	case instruction.SerialBeacon:
		mode := strings.ToUpper(string(action.State))
		if action.State == instruction.PeripheralBlink {
			command = fmt.Sprintf("AT+BEACON=%s,%d", mode, action.PeriodMS)
		} else {
			command = "AT+BEACON=" + mode
		}
	case instruction.SerialBuzzer:
		command = "AT+BUZZER=" + strings.ToUpper(string(action.State))
	case instruction.SerialRelay:
		command = fmt.Sprintf("AT+RELAY=%d,%s", action.RelayID, strings.ToUpper(string(action.State)))
	case instruction.SerialInfo:
		command = "AT+INFO?"
	case instruction.SerialStatus:
		command = "AT+STATUS?"
	default:
		return "", errors.New("unsupported serial action")
	}
	return command + "\r\n", nil
}

// readATResponse collects partial serial reads until a final response line or deadline.
func readATResponse(port io.Reader, timeout time.Duration) (atResponse, error) {
	deadline := time.Now().Add(timeout)
	var pending string
	response := atResponse{}
	buffer := make([]byte, 128)
	received := 0
	for time.Now().Before(deadline) {
		n, err := port.Read(buffer)
		if err != nil {
			return atResponse{}, fmt.Errorf("serial read: %w", err)
		}
		if n == 0 {
			continue
		}
		received += n
		if received > 4096 {
			return atResponse{}, errors.New("serial response exceeds 4096 bytes")
		}
		pending += string(buffer[:n])
		for {
			lineEnd := strings.IndexByte(pending, '\n')
			if lineEnd < 0 {
				break
			}
			line := strings.TrimSuffix(pending[:lineEnd], "\r")
			pending = pending[lineEnd+1:]
			final, done, parseErr := parseATResponseLine(line)
			if parseErr != nil {
				return atResponse{}, parseErr
			}
			if done {
				final.Data = response.Data
				return final, nil
			}
			response.Data = append(response.Data, line)
		}
	}
	return atResponse{}, errors.New("serial response timeout")
}

// parseATResponseLine recognizes final response lines; any other non-empty line is query data.
func parseATResponseLine(line string) (atResponse, bool, error) {
	if line == "OK" {
		return atResponse{}, true, nil
	}
	if line == "ERROR" {
		return atResponse{Error: "ERROR"}, true, nil
	}
	if reason, ok := strings.CutPrefix(line, "ERROR:"); ok {
		if reason == "" || strings.ContainsAny(reason, "\r\n") {
			return atResponse{}, false, errors.New("invalid serial error response")
		}
		return atResponse{Error: reason}, true, nil
	}
	if line == "" || strings.ContainsRune(line, '\r') {
		return atResponse{}, false, errors.New("invalid serial response line")
	}
	return atResponse{}, false, nil
}
