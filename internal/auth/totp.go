// File purpose: Generates and verifies TOTP factors for interactive sign-in.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"image/png"
	"time"

	"github.com/RealisLux/NeoDSE/internal/identity"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/pquerna/otp/totp"
)

// NewTOTP returns a manual entry key and a locally rendered QR code.
func NewTOTP(username string) (secret, qr string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "NeoDSE", AccountName: username})
	if err != nil {
		return "", "", err
	}
	img, err := key.Image(256, 256)
	if err != nil {
		return "", "", err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", "", err
	}
	return key.Secret(), "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// TOTPStep returns the actual counter to consume, allowing one interval of
// clock drift. An older accepted counter must never overwrite a newer one.
func TOTPStep(secret, code string, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	for _, offset := range []int{0, -1, 1} {
		at := now.Add(time.Duration(offset) * 30 * time.Second)
		expected, err := totp.GenerateCode(secret, at)
		if err == nil && subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return at.Unix() / 30, true
		}
	}
	return 0, false
}

func totpCipher(key string) (cipher.AEAD, error) {
	raw, err := keyderivation.ParsePSK(key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// SealTOTP binds the seed and the digest of a random recovery code to one
// immutable subject. The recovery code itself is returned exactly once.
func SealTOTP(key, id, secret string) (sealed []byte, recovery string, err error) {
	aead, err := totpCipher(key)
	if err != nil {
		return nil, "", err
	}
	recovery = identity.RandomHex(16)
	digest := sha256.Sum256([]byte(recovery))
	payload := append(digest[:], secret...)
	// #nosec G407 -- EXC-TOTP-RANDOM-NONCE: NewGCMWithRandomNonce generates and prepends the nonce internally.
	return aead.Seal(nil, nil, payload, []byte(id)), recovery, nil
}

func OpenTOTP(key, id string, sealed []byte, code string) (secret string, recovery bool, err error) {
	aead, err := totpCipher(key)
	if err != nil {
		return "", false, err
	}
	payload, err := aead.Open(nil, nil, sealed, []byte(id))
	if err != nil || len(payload) <= sha256.Size {
		return "", false, errors.New("cannot open authenticator enrollment")
	}
	digest := sha256.Sum256([]byte(code))
	return string(payload[sha256.Size:]), subtle.ConstantTimeCompare(payload[:sha256.Size], digest[:]) == 1, nil
}
