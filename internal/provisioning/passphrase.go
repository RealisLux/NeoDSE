// File purpose: Reads one administrator passphrase from a terminal without echo or from the first line of piped input.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package provisioning

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

// ErrPassphraseMismatch reports differing entries of a new passphrase.
var ErrPassphraseMismatch = errors.New("passphrases do not match")

// ReadPassphrase reads one line of at most limit bytes. A terminal is prompted
// on output with echo disabled; other input supplies the passphrase on its
// first line. Input is read one byte at a time so later lines, such as a
// provisioning block, stay unread. Cancellation restores the terminal.
func ReadPassphrase(ctx context.Context, input *os.File, output io.Writer, prompt string, limit int) ([]byte, error) {
	return readPassphrase(ctx, input, output, prompt, limit, false)
}

// ReadNewPassphrase reads a passphrase and, on a terminal, a matching confirmation.
func ReadNewPassphrase(ctx context.Context, input *os.File, output io.Writer, prompt string, limit int) ([]byte, error) {
	return readPassphrase(ctx, input, output, prompt, limit, true)
}

func readPassphrase(ctx context.Context, input *os.File, output io.Writer, prompt string, limit int, confirm bool) ([]byte, error) {
	if limit < 1 {
		return nil, errors.New("invalid passphrase size limit")
	}
	restore, err := disableEcho(input)
	if err != nil {
		return nil, err
	}
	if restore != nil {
		defer restore()
	}
	read := func(prompt string) ([]byte, error) {
		if restore != nil {
			if _, err := io.WriteString(output, prompt); err != nil {
				return nil, err
			}
			defer fmt.Fprintln(output)
		}
		passphrase, err := readLine(&terminalInput{ctx: ctx, file: input}, limit)
		if contextErr := ctx.Err(); contextErr != nil {
			clear(passphrase)
			return nil, contextErr
		}
		return passphrase, err
	}
	passphrase, err := read(prompt)
	if err != nil || restore == nil || !confirm {
		return passphrase, err
	}
	confirmation, err := read("Repeat the passphrase: ")
	defer clear(confirmation)
	if err == nil && !bytes.Equal(passphrase, confirmation) {
		err = ErrPassphraseMismatch
	}
	if err != nil {
		clear(passphrase)
		return nil, err
	}
	return passphrase, nil
}

// readLine returns bytes before the first newline, or before EOF after input.
func readLine(input io.Reader, limit int) ([]byte, error) {
	line := make([]byte, 0, 64)
	var current [1]byte
	for {
		count, err := input.Read(current[:])
		if count == 1 {
			if current[0] == '\n' {
				break
			}
			if len(line) == limit {
				clear(line)
				return nil, fmt.Errorf("passphrase exceeds %d bytes", limit)
			}
			line = append(line, current[0])
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			break
		}
		if errors.Is(err, io.EOF) {
			return nil, errors.New("no passphrase was entered")
		}
		if err != nil {
			clear(line)
			return nil, err
		}
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	if len(line) == 0 {
		return nil, errors.New("no passphrase was entered")
	}
	return line, nil
}

// descriptor returns the open file descriptor of input in system-call form.
func descriptor(input *os.File) (int32, error) {
	fd := input.Fd()
	if fd == ^uintptr(0) {
		return 0, os.ErrClosed
	}
	if fd > math.MaxInt32 {
		return 0, os.ErrInvalid
	}
	return int32(fd), nil
}

// disableEcho turns off terminal echo while keeping line editing and signals.
func disableEcho(input *os.File) (func(), error) {
	fd, err := descriptor(input)
	if err != nil {
		return nil, err
	}
	original, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
	if errors.Is(err, unix.ENOTTY) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read terminal attributes: %w", err)
	}
	silent := *original
	silent.Lflag &^= unix.ECHO
	silent.Lflag |= unix.ICANON | unix.ISIG
	silent.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(int(fd), unix.TCSETS, &silent); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}
	return func() { _ = unix.IoctlSetTermios(int(fd), unix.TCSETS, original) }, nil
}

type terminalInput struct {
	ctx  context.Context
	file *os.File
}

// Read waits for file input in short intervals so an idle terminal or pipe
// cannot retain the provisioning lock after SIGINT or SIGTERM.
func (input *terminalInput) Read(buffer []byte) (int, error) {
	fd, err := descriptor(input.file)
	if err != nil {
		return 0, err
	}
	for {
		if err := input.ctx.Err(); err != nil {
			return 0, err
		}
		poll := []unix.PollFd{{Fd: fd, Events: unix.POLLIN}}
		ready, err := unix.Poll(poll, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if ready > 0 {
			return input.file.Read(buffer)
		}
	}
}
