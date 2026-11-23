// File purpose: Implements the minimal read-only RFB subset needed for JPEG capture.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"net"
	"time"

	"github.com/RealisLux/NeoDSE/internal/wire"
)

const (
	maxRFBNameBytes = 4096
	rfbIOTimeout    = 10 * time.Second
)

var jpegQualities = [...]int{90, 82, 74, 66, 58, 50}

type rfbViewer struct {
	tlsConfig     *tls.Config
	connection    net.Conn
	ioTimeout     time.Duration
	password      string
	width         uint16
	height        uint16
	frame         *image.RGBA
	receivedFrame bool
}

// newRFBViewer creates a minimal client that can never emit remote input events.
func newRFBViewer(connection net.Conn, password string, configuration *tls.Config) *rfbViewer {
	return &rfbViewer{connection: connection, password: password, tlsConfig: configuration, ioTimeout: rfbIOTimeout}
}

// initialize negotiates RFB 3.8, authenticates, and requests the first full frame.
func (viewer *rfbViewer) initialize() error {
	if err := viewer.connection.SetDeadline(time.Now().Add(viewer.ioTimeout)); err != nil {
		return err
	}
	defer viewer.connection.SetDeadline(time.Time{})
	version := make([]byte, 12)
	if _, err := io.ReadFull(viewer.connection, version); err != nil {
		return err
	}
	if string(version) != "RFB 003.008\n" {
		return errors.New("invalid RFB version")
	}
	if err := writeMessage(viewer.connection, []byte("RFB 003.008\n")); err != nil {
		return err
	}
	var count uint8
	if err := binary.Read(viewer.connection, binary.BigEndian, &count); err != nil || count == 0 {
		return errors.New("RFB server offered no security type")
	}
	types := make([]byte, count)
	if _, err := io.ReadFull(viewer.connection, types); err != nil {
		return err
	}
	if bytes.IndexByte(types, 19) < 0 {
		return errors.New("RFB certificate-authenticated TLS unavailable")
	}
	if err := viewer.authenticateVeNCrypt(); err != nil {
		return err
	}
	var securityResult uint32
	if err := binary.Read(viewer.connection, binary.BigEndian, &securityResult); err != nil {
		return err
	}
	if securityResult != 0 {
		return errors.New("RFB authentication rejected")
	}
	if err := writeMessage(viewer.connection, []byte{1}); err != nil {
		return err
	}
	return viewer.readServerInit()
}

// authenticateVeNCrypt accepts only VeNCrypt 0.2 X509Plain (262). Credentials
// and all subsequent RFB traffic are sent only after certificate verification.
func (viewer *rfbViewer) authenticateVeNCrypt() error {
	defer func() { viewer.password = "" }()
	if viewer.tlsConfig == nil {
		return errors.New("VNC TLS trust is unavailable")
	}
	if err := writeMessage(viewer.connection, []byte{19}); err != nil {
		return err
	}
	var version [2]byte
	if _, err := io.ReadFull(viewer.connection, version[:]); err != nil {
		return err
	}
	if version != [2]byte{0, 2} {
		return errors.New("unsupported VeNCrypt version")
	}
	if err := writeMessage(viewer.connection, version[:]); err != nil {
		return err
	}
	var accepted [1]byte
	if _, err := io.ReadFull(viewer.connection, accepted[:]); err != nil {
		return err
	}
	if accepted[0] != 0 {
		return errors.New("VeNCrypt version rejected")
	}
	var count uint8
	if err := binary.Read(viewer.connection, binary.BigEndian, &count); err != nil {
		return err
	}
	supported := false
	for range int(count) {
		var subtype uint32
		if err := binary.Read(viewer.connection, binary.BigEndian, &subtype); err != nil {
			return err
		}
		supported = supported || subtype == 262
	}
	if !supported {
		return errors.New("VeNCrypt X509Plain unavailable")
	}
	if err := binary.Write(viewer.connection, binary.BigEndian, uint32(262)); err != nil {
		return err
	}
	if _, err := io.ReadFull(viewer.connection, accepted[:]); err != nil {
		return err
	}
	if accepted[0] != 1 {
		return errors.New("VeNCrypt TLS upgrade rejected")
	}
	secure := tls.Client(viewer.connection, viewer.tlsConfig)
	if err := secure.Handshake(); err != nil {
		return fmt.Errorf("VNC TLS verification: %w", err)
	}
	viewer.connection = secure
	const username = "neodse-ui"
	passwordLength := len(viewer.password)
	if passwordLength == 0 || passwordLength > vncTokenMaxBytes {
		return errors.New("invalid VNC credential length")
	}
	credentials := make([]byte, 8+len(username)+passwordLength)
	defer clear(credentials)
	binary.BigEndian.PutUint32(credentials[:4], uint32(len(username)))
	binary.BigEndian.PutUint32(credentials[4:8], uint32(passwordLength))
	copy(credentials[8:], username)
	copy(credentials[8+len(username):], viewer.password)
	return writeMessage(viewer.connection, credentials)
}

// readServerInit validates the framebuffer and selects the sole supported raw encoding.
func (viewer *rfbViewer) readServerInit() error {
	var header struct {
		Width, Height uint16
		_             [16]byte // Server pixel format is replaced below.
		NameLength    uint32
	}
	if err := binary.Read(viewer.connection, binary.BigEndian, &header); err != nil {
		return err
	}
	viewer.width, viewer.height = header.Width, header.Height
	if viewer.width == 0 || viewer.height == 0 || uint64(viewer.width)*uint64(viewer.height) > wire.MaxDisplayPixels {
		return errors.New("invalid RFB framebuffer size")
	}
	if header.NameLength > maxRFBNameBytes {
		return errors.New("invalid RFB server name")
	}
	if _, err := io.CopyN(io.Discard, viewer.connection, int64(header.NameLength)); err != nil {
		return err
	}
	viewer.frame = image.NewRGBA(image.Rect(0, 0, int(viewer.width), int(viewer.height)))
	setPixelFormat := []byte{0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}
	setEncodings := []byte{2, 0, 0, 1, 0, 0, 0, 0}
	if err := writeMessage(viewer.connection, append(setPixelFormat, setEncodings...)); err != nil {
		return err
	}
	return viewer.requestUpdate(false)
}

// nextJPEG applies one complete RFB update and encodes the accumulated framebuffer.
func (viewer *rfbViewer) nextJPEG() ([]byte, error) {
	for {
		// Only an already captured desktop may legitimately remain silent indefinitely.
		deadline := time.Time{}
		if !viewer.receivedFrame {
			deadline = time.Now().Add(viewer.ioTimeout)
		}
		if err := viewer.connection.SetReadDeadline(deadline); err != nil {
			return nil, err
		}
		var messageType uint8
		if err := binary.Read(viewer.connection, binary.BigEndian, &messageType); err != nil {
			return nil, err
		}
		if err := viewer.connection.SetDeadline(time.Now().Add(viewer.ioTimeout)); err != nil {
			return nil, err
		}
		switch messageType {
		case 0:
			if err := viewer.readFramebufferUpdate(); err != nil {
				return nil, err
			}
			encoded, err := encodeBoundedJPEG(viewer.frame, displayChunkBytes)
			if err != nil {
				return nil, err
			}
			if err := viewer.requestUpdate(true); err != nil {
				return nil, err
			}
			viewer.receivedFrame = true
			return encoded, nil
		case 2:
			continue
		case 3:
			if err := viewer.discardServerCutText(); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported RFB server message %d", messageType)
		}
	}
}

// encodeBoundedJPEG preserves the highest configured quality that fits the relay limit.
func encodeBoundedJPEG(frame image.Image, limit int) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("invalid JPEG size limit")
	}
	for _, quality := range jpegQualities {
		var encoded bytes.Buffer
		if err := jpeg.Encode(&encoded, frame, &jpeg.Options{Quality: quality}); err != nil {
			return nil, err
		}
		if encoded.Len() <= limit {
			return encoded.Bytes(), nil
		}
	}
	return nil, errors.New("encoded display frame exceeds transport limit")
}

// readFramebufferUpdate validates and applies every raw rectangle in one server update.
func (viewer *rfbViewer) readFramebufferUpdate() error {
	var update struct {
		_          uint8
		Rectangles uint16
	}
	if err := binary.Read(viewer.connection, binary.BigEndian, &update); err != nil {
		return err
	}
	for range update.Rectangles {
		var rect struct {
			X, Y, Width, Height uint16
			Encoding            int32
		}
		if err := binary.Read(viewer.connection, binary.BigEndian, &rect); err != nil {
			return err
		}
		x, y, width, height := int(rect.X), int(rect.Y), int(rect.Width), int(rect.Height)
		if rect.Encoding != 0 || x+width > int(viewer.width) || y+height > int(viewer.height) {
			return errors.New("unsupported or invalid RFB rectangle")
		}
		// Read each raw BGRX row straight into its final position.
		for row := range height {
			offset := viewer.frame.PixOffset(x, y+row)
			pixels := viewer.frame.Pix[offset : offset+4*width]
			if _, err := io.ReadFull(viewer.connection, pixels); err != nil {
				return err
			}
			for i := 0; i < len(pixels); i += 4 {
				pixels[i], pixels[i+2], pixels[i+3] = pixels[i+2], pixels[i], 255
			}
		}
	}
	return nil
}

// requestUpdate asks Weston for a full or incremental framebuffer update.
func (viewer *rfbViewer) requestUpdate(incremental bool) error {
	request := make([]byte, 10)
	request[0] = 3
	binary.BigEndian.PutUint16(request[6:8], viewer.width)
	binary.BigEndian.PutUint16(request[8:10], viewer.height)
	if incremental {
		request[1] = 1
	}
	return writeMessage(viewer.connection, request)
}

// discardServerCutText consumes bounded clipboard notifications without exposing them.
func (viewer *rfbViewer) discardServerCutText() error {
	header := make([]byte, 7)
	if _, err := io.ReadFull(viewer.connection, header); err != nil {
		return err
	}
	length := binary.BigEndian.Uint32(header[3:])
	if length > 1<<20 {
		return errors.New("RFB clipboard message too large")
	}
	_, err := io.CopyN(io.Discard, viewer.connection, int64(length))
	return err
}

// writeMessage handles short writes so protocol messages cannot be truncated.
func writeMessage(writer io.Writer, message []byte) error {
	for len(message) > 0 {
		written, err := writer.Write(message)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		message = message[written:]
	}
	return nil
}
