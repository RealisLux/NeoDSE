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
