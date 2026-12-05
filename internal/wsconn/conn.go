// File purpose: Implements bounded WebSocket operations shared by the control services.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package wsconn provides the control channel's WebSocket message and keepalive operations.
package wsconn

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/coder/websocket"
)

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

// WriteJSON sends one JSON value in a text message.
func WriteJSON(ctx context.Context, conn *websocket.Conn, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return WriteText(ctx, conn, data)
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
