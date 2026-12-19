// File purpose: Checks TOTP interoperability and enrollment confidentiality.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package auth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestTOTPStep(t *testing.T) {
	// RFC 6238 Appendix B, SHA-1, truncated to six digits.
	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for _, sec := range []int64{29, 59, 89} {
		if step, ok := TOTPStep(seed, "287082", time.Unix(sec, 0)); !ok || step != 1 {
			t.Errorf("time %d got %d, %t", sec, step, ok)
		}
	}
	for _, code := range []string{"287082", "94287082", "12345", "abcdef"} {
		if _, ok := TOTPStep(seed, code, time.Unix(90, 0)); ok {
			t.Fatal("accepted stale or invalid code")
		}
	}
}

func TestTOTPEnrollment(t *testing.T) {
	key := strings.Repeat("12", 32)
	secret, qr, err := NewTOTP("operator")
	if err != nil || len(secret) != 32 || !strings.HasPrefix(qr, "data:image/png;base64,iVBOR") {
		t.Fatal("invalid enrollment")
	}
	sealed, recovery, err := SealTOTP(key, "one", secret)
	if err != nil || len(recovery) != 32 || bytes.Contains(sealed, []byte(secret)) || bytes.Contains(sealed, []byte(recovery)) {
		t.Fatal("invalid encrypted enrollment")
	}
	again, _, err := SealTOTP(key, "one", secret)
	if err != nil || len(sealed) < 12 || len(again) < 12 || bytes.Equal(again[:12], sealed[:12]) {
		t.Fatal("missing or repeated AES-GCM nonce")
	}
	if got, ok, err := OpenTOTP(key, "one", sealed, recovery); err != nil || !ok || got != secret {
		t.Fatal("failed to open enrollment")
	}
	if _, ok, err := OpenTOTP(key, "one", sealed, "invalid"); err != nil || ok {
		t.Fatal("accepted incorrect recovery")
	}
	if _, _, err := OpenTOTP(key, "two", sealed, recovery); err == nil {
		t.Fatal("accepted different subject")
	}
	sealed[0] ^= 1
	if _, _, err := OpenTOTP(key, "one", sealed, recovery); err == nil {
		t.Fatal("accepted corruption")
	}
}
