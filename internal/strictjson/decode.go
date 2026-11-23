// File purpose: Decodes a single JSON value at service and storage boundaries.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package strictjson

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

// Decode rejects unknown struct fields and requires EOF after the value.
func Decode(r io.Reader, dst any) error {
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

// DecodeLimited counts the whole input, including trailing whitespace.
func DecodeLimited(r io.Reader, maxBytes int64, dst any) error {
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return errors.New("invalid JSON size limit")
	}
	reader := &io.LimitedReader{R: r, N: maxBytes + 1}
	err := Decode(reader, dst)
	if reader.N == 0 {
		return fmt.Errorf("JSON input exceeds %d bytes", maxBytes)
	}
	return err
}
