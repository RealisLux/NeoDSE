// File purpose: Sends bounded typed requests to the local renderer.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/strictjson"
)

const uiCommandResponseTimeout = 20 * time.Second

var errOverlayHidden = errors.New("“Overlays on waiting screen” is off in Display settings → Appearance")

// restartRendererService waits for the replacement before the controller
// sends content again. The UI unit waits 15 seconds before starting a new UI.
func (a *Agent) restartRendererService() error {
	previous, err := os.Stat(a.config.Agent.UISocket)
	if err != nil {
		return err
	}
	if err := a.sendUICommand(uiCommandRequest{Command: "restart"}); err != nil {
		return err
	}
	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for replacement renderer: %w", ctx.Err())
		case <-ticker.C:
			current, err := os.Stat(a.config.Agent.UISocket)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return err
			}
			// The renderer enables group access only after listen succeeds.
			if current.Mode()&os.ModeSocket != 0 && current.Mode().Perm()&0o020 != 0 && !sameRendererSocket(previous, current) {
				return nil
			}
		}
	}
}

// sendUICommand sends one typed UI request and requires an affirmative response.
func (a *Agent) sendUICommand(payload any) error {
	return a.sendUICommandContext(a.ctx, payload)
}

func (a *Agent) sendUICommandContext(ctx context.Context, payload any) error {
	response, err := a.sendUIRequest(ctx, payload)
	if err != nil {
		return err
	}
	if response.Status == "hidden" {
		switch payload.(type) {
		case uiBannerRequest, uiBorderRequest:
			return errOverlayHidden
		}
	}
	if response.Status != "accepted" {
		if response.Error == "" {
			response.Error = "command rejected"
		}
		return fmt.Errorf("UI acknowledgement: %s", response.Error)
	}
	return nil
}

// uiResponse is the bounded response envelope returned by the local UI process.
type uiResponse struct {
	Status string `json:"status"`
	Error  string `json:"error"`
}

// uiCommandRequest carries a renderer command that takes no arguments.
type uiCommandRequest struct {
	Command string `json:"cmd"`
}

// uiPlaybackRequest updates timing and overlays without reloading its documents.
type uiPlaybackRequest struct {
	Overlays instruction.PlaylistOverlays `json:"overlays,omitzero"`
	Command  string                       `json:"cmd"`
	Interval int                          `json:"interval,omitempty"`
	StartAt  int64                        `json:"start_at"`
}

// uiPlaylistRequest supplies one validated playlist to the local UI.
type uiPlaylistRequest struct {
	Overlays  instruction.PlaylistOverlays `json:"overlays,omitzero"`
	Command   string                       `json:"cmd"`
	URLs      []string                     `json:"urls"`
	Durations []int                        `json:"durations,omitempty"`
	Interval  int                          `json:"interval,omitempty"`
	StartAt   int64                        `json:"start_at,omitempty"`
}

// uiBannerRequest supplies one validated transient overlay to the local UI.
type uiBannerRequest struct {
	Command         string `json:"cmd"`
	Message         string `json:"message"`
	Severity        string `json:"severity"`
	DurationSeconds int    `json:"duration_seconds"`
}

// uiBorderRequest supplies one validated transient screen border to the local UI.
type uiBorderRequest struct {
	Command         string `json:"cmd"`
	Severity        string `json:"severity"`
	DurationSeconds int    `json:"duration_seconds"`
}

// uiStatusRequest supplies the local connectivity status rendered by the UI.
type uiStatusRequest struct {
	ProxyFailed  bool   `json:"proxy_failed"`
	Command      string `json:"cmd"`
	AgentName    string `json:"agent_name"`
	FriendlyName string `json:"friendly_name,omitempty"`
	AgentIP      string `json:"agent_ip"`
	Stage        string `json:"stage"`
	Severity     string `json:"severity"`
	Message      string `json:"message"`
}

// uiProxyAuthRequest replaces the session-bound proxy credential held by WebKit.
type uiProxyAuthRequest struct {
	Command string `json:"cmd"`
	AgentID string `json:"agent_id"`
	Token   string `json:"token"`
}

// uiProxyConfigRequest supplies the loopback proxy relay URL to WebKit.
type uiProxyConfigRequest struct {
	Command string `json:"cmd"`
	URL     string `json:"url"`
}

// sendUIRequest performs one bounded request-response exchange over local Unix IPC.
func (a *Agent) sendUIRequest(ctx context.Context, payload any) (uiResponse, error) {
	var response uiResponse
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := 2 * time.Second
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "unix", a.config.Agent.UISocket)
	if err != nil {
		return response, err
	}
	defer conn.Close()
	// Shutdown must interrupt an unresponsive renderer instead of waiting for
	// its application acknowledgement deadline while Run joins its workers.
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()

	data, err := json.Marshal(payload)
	if err != nil {
		return response, err
	}
	if len(data)+1 > 1<<20 {
		return response, errors.New("UI request exceeds 1 MiB")
	}
	data = append(data, '\n')

	// A renderer that stops reading must not block the agent indefinitely.
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	if err := writeMessage(conn, data); err != nil {
		return response, err
	}

	if unixConn, ok := conn.(*net.UnixConn); ok {
		if err := unixConn.CloseWrite(); err != nil {
			return response, err
		}
	}

	// Allow time for the GTK main thread to apply the command.
	if err := conn.SetReadDeadline(time.Now().Add(uiCommandResponseTimeout)); err != nil {
		return response, err
	}

	response, err = decodeUIResponse(conn, 4096)
	if err != nil {
		return response, fmt.Errorf("UI response: %w", err)
	}

	return response, nil
}

// decodeUIResponse strictly decodes one bounded UI response value.
func decodeUIResponse(reader io.Reader, maxBytes int64) (uiResponse, error) {
	var response uiResponse
	err := strictjson.DecodeLimited(reader, maxBytes, &response)
	return response, err
}
