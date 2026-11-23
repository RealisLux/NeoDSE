// File purpose: Verifies size and framing at the shared JSON boundary.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package strictjson

import (
	"strings"
	"testing"
	"testing/iotest"
)

func TestDecodeLimited(t *testing.T) {
	for _, tc := range []struct {
		input string
		limit int64
		valid bool
	}{
		{"{} ", 3, true},
		{"{} ", 2, false},
		{"{}{}", 2, false},
		{"{}{}", 8, false},
		{"{}x", 8, false},
		{`{"extra":true}`, 16, false},
		{"{}", 0, false},
	} {
		r := iotest.OneByteReader(strings.NewReader(tc.input))
		if err := DecodeLimited(r, tc.limit, &struct{}{}); (err == nil) != tc.valid {
			t.Errorf("input %q, limit %d: %v", tc.input, tc.limit, err)
		}
	}
}
