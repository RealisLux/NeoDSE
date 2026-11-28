// File purpose: Implements bounded WebSocket operations shared by the control services.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package wsconn provides the control channel's WebSocket message and keepalive operations.
package wsconn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/coder/websocket"
)

// JSONReader reuses one buffer for a session's ordered messages. The caller
// owns teardown on decode errors, including immediate shutdown.
type JSONReader struct {
	buf bytes.Buffer
}

// Read decodes exactly one message under the WebSocket's read limit.
func (r *JSONReader) Read(ctx context.Context, conn *websocket.Conn, dst any) error {
	_, msg, err := conn.Reader(ctx)
	if err != nil {
		return err
	}
	r.buf.Reset()
	if _, err := r.buf.ReadFrom(msg); err != nil {
		return err
	}
	return json.Unmarshal(r.buf.Bytes(), dst)
}

// WriteText leaves a frame boundary every 16 KiB in large messages so the
// reader can send automatic pong replies during a slow display transfer.
func WriteText(ctx context.Context, conn *websocket.Conn, data []byte) error {
	const fragmentBytes = 16 << 10
	if len(data) <= fragmentBytes {
		return conn.Write(ctx, websocket.MessageText, data)
	}
	w, err := conn.Writer(ctx, websocket.MessageText)
	if err != nil {
		return err
	}
	for fragment := range slices.Chunk(data, fragmentBytes) {
		if _, err = w.Write(fragment); err != nil {
			break
		}
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		// An incomplete application message requires a fresh connection.
		_ = conn.CloseNow()
	}
	return err
}

// WriteJSON preserves the newline-terminated JSON encoding used by wsjson.
func WriteJSON(ctx context.Context, conn *websocket.Conn, value any) error {
	var data bytes.Buffer
	if err := json.NewEncoder(&data).Encode(value); err != nil {
		return err
	}
	return WriteText(ctx, conn, data.Bytes())
}

// Ping keeps one deadline across attempts. The WebSocket library gives control
// writes five seconds to acquire the writer, while a data write can take fifteen.
// A timeout acquiring that lock leaves the connection usable for another attempt.
func Ping(ctx context.Context, conn *websocket.Conn, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		err := conn.Ping(ctx)
		if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return err
		}
	}
}
