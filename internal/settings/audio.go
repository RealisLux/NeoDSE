// File purpose: Validates the bounded PCM format used for uploaded notification sounds.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package settings

import "encoding/binary"

const MaxWAV = 44100*4*10 + 4096

// ValidWAV accepts mono or stereo signed 16-bit little-endian PCM at 44.1 kHz, up to
// ten seconds. Permit ordinary metadata chunks but reject ambiguous layouts.
func ValidWAV(b []byte) bool {
	u := binary.LittleEndian
	if len(b) < 46 || len(b) > MaxWAV || string(b[:4]) != "RIFF" || string(b[8:12]) != "WAVE" || int(u.Uint32(b[4:])) != len(b)-8 {
		return false
	}
	var frame uint16
	data := false
	for b = b[12:]; len(b) > 0; {
		if len(b) < 8 {
			return false
		}
		size := int64(u.Uint32(b[4:]))
		end := 8 + size + size%2
		if end > int64(len(b)) {
			return false
		}
		switch string(b[:4]) {
		case "fmt ":
			if frame != 0 || size != 16 || u.Uint16(b[8:]) != 1 || u.Uint32(b[12:]) != 44100 || u.Uint16(b[22:]) != 16 {
				return false
			}
			channels := u.Uint16(b[10:])
			if channels != 1 && channels != 2 {
				return false
			}
			frame = channels * 2
			if u.Uint32(b[16:]) != 44100*uint32(frame) || u.Uint16(b[20:]) != frame {
				return false
			}

		case "data":
			if frame == 0 || data || size == 0 || size > 441000*int64(frame) || size%int64(frame) != 0 {
				return false
			}
			data = true
		case "LIST", "JUNK", "bext", "fact":
		default:
			return false
		}
		b = b[end:]
	}
	return data
}
