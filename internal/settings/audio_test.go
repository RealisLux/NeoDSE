// File purpose: Checks audio format and size boundaries for custom alerts.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package settings

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestWAV(t *testing.T) {
	for _, key := range Defaults().Sounds() {
		data, err := os.ReadFile("../../assets/sounds/" + key + ".wav")
		if err != nil || !ValidWAV(data) {
			t.Fatal(key, err)
		}
		for _, offset := range []int{0, 4, 8, 12, 16, 20, 22, 24, 28, 32, 34} {
			invalid := append([]byte{}, data...)
			invalid[offset] ^= 1
			if ValidWAV(invalid) {
				t.Fatal("corrupt header accepted", offset)
			}
		}
		if ValidWAV(data[:40]) || ValidWAV(data[:len(data)-1]) {
			t.Fatal("truncated sound")
		}
		binary.LittleEndian.PutUint32(data[16:], 0xffffffff)
		if ValidWAV(data) {
			t.Fatal("invalid chunk size")
		}
	}
}

func TestWAVDurationAndChannels(t *testing.T) {
	u := binary.LittleEndian
	for _, channels := range []int{1, 2, 3} {
		for _, frames := range []int{441000, 441001} {
			frame := 2 * channels
			b := make([]byte, 44+frames*frame)
			copy(b, "RIFF")
			u.PutUint32(b[4:], uint32(len(b)-8))
			copy(b[8:], "WAVEfmt ")
			u.PutUint32(b[16:], 16)
			u.PutUint16(b[20:], 1)
			u.PutUint16(b[22:], uint16(channels))
			u.PutUint32(b[24:], 44100)
			u.PutUint32(b[28:], uint32(44100*frame))
			u.PutUint16(b[32:], uint16(frame))
			u.PutUint16(b[34:], 16)
			copy(b[36:], "data")
			u.PutUint32(b[40:], uint32(frames*frame))
			if ValidWAV(b) != (channels <= 2 && frames == 441000) {
				t.Fatal(channels, frames)
			}
		}
	}
}
