// File purpose: Converts typed HTTP action routes into durable desired-state changes or transient commands.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/RealisLux/NeoDSE/internal/strictjson"
)

const broadcastTarget = "*"

// handlePlaylist replaces or clears durable content without a hardware operation.
func (s *Server) handlePlaylist(w http.ResponseWriter, r *http.Request, target string) {
	content := instruction.ContentState{Mode: instruction.ContentDefault}
	if r.Method == http.MethodPut {
		var request playlistRequest
		if !decodeJSONBody(w, r, &request) {
			return
		}
		content = instruction.ContentState{
			Mode: instruction.ContentPlaylist, URLs: request.URLs, Durations: request.Durations,
			ProxyAllow: request.ProxyAllow, Interval: request.Interval, StartAt: request.StartAt,
		}
		// Use one clock origin for broadcasts and reconnects, even for an immediate start.
		if content.StartAt == 0 && len(content.URLs) > 1 {
			content.StartAt = time.Now().Unix()
		}
		if err := content.Validate(); err != nil {
			message := "invalid playlist"
			if errors.Is(err, instruction.ErrSinglePageInterval) || errors.Is(err, instruction.ErrPlaylistInterval) {
				message = err.Error()
			}
			writeAPIError(w, http.StatusBadRequest, message)
			return
		}
	}
	s.dispatchDesiredChange(w, r, target, store.DesiredChange{Content: &content})
}

// handlePlaylistReconciliation updates only playlist timing from SQLite authority.
func (s *Server) handlePlaylistReconciliation(w http.ResponseWriter, r *http.Request, target string) {
	var request syncRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	startAtTime, err := parseLocalMinute(request.StartAt, time.Local)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "playlist start time is outside supported bounds")
		return
	}
	startAt := startAtTime.Unix()
	if startAt < 0 || startAt > instruction.MaxPlaylistStartAt {
		writeAPIError(w, http.StatusBadRequest, "playlist start time is outside supported bounds")
		return
	}
	s.dispatchDesiredChange(w, r, target, store.DesiredChange{StartAt: &startAt})
}

// handleDisplay dispatches one transient HDMI-CEC display command.
func (s *Server) handleDisplay(w http.ResponseWriter, r *http.Request, target string) {
	s.handleValueCommand(w, r, target, instruction.NewCommand(instruction.DisplayCommand{Operation: instruction.DisplayOperation(r.PathValue("operation"))}))
}

// handleDisplayVolume validates and dispatches one absolute CEC audio level.
func (s *Server) handleDisplayVolume(w http.ResponseWriter, r *http.Request, target string) {
	var request displayVolumeRequest
	if !decodeJSONBody(w, r, &request) {
		return
	}
	if request.Level == nil || *request.Level > 100 {
		writeAPIError(w, http.StatusBadRequest, "volume level must be between 0 and 100")
		return
	}
	s.handleValueCommand(w, r, target, instruction.NewCommand(instruction.DisplayVolumeCommand{Level: *request.Level}))
}

// handleValueCommand validates a path-derived command before durable dispatch.
func (s *Server) handleValueCommand(w http.ResponseWriter, r *http.Request, target string, command instruction.Command) {
	if err := command.Validate(); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid command")
		return
	}
	s.dispatchCommand(w, r, target, command)
}

// handleSerial strictly decodes and validates a structured peripheral action.
func (s *Server) handleSerial(w http.ResponseWriter, r *http.Request, target string) {
	var request instruction.SerialCommand
	if !decodeJSONBody(w, r, &request) {
		return
	}
	command := instruction.NewCommand(request)
	if err := command.Validate(); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid serial action")
		return
	}
	s.dispatchCommand(w, r, target, command)
}

// handleBanner validates and dispatches one transient GTK overlay message.
func (s *Server) handleBanner(w http.ResponseWriter, r *http.Request, target string) {
	var request instruction.BannerCommand
	if !decodeJSONBody(w, r, &request) {
		return
	}
	command := instruction.NewCommand(request)
	if err := command.Validate(); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid banner")
		return
	}
	s.dispatchCommand(w, r, target, command)
}

// handleBorder validates and dispatches one transient screen border.
func (s *Server) handleBorder(w http.ResponseWriter, r *http.Request, target string) {
	payload := instruction.BorderCommand{DurationSeconds: 5}
	if !decodeJSONBody(w, r, &payload) {
		return
	}
	if payload.Validate() != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid border")
		return
	}
	s.dispatchCommand(w, r, target, instruction.NewCommand(payload))
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request, target string) {
	s.dispatchCommand(w, r, target, instruction.NewCommand(instruction.ReloadCommand{}))
}

func (s *Server) handleSound(w http.ResponseWriter, r *http.Request, target string) {
	s.handleValueCommand(w, r, target, instruction.NewCommand(instruction.SoundCommand{Profile: instruction.SoundProfile(r.PathValue("profile"))}))
}

// dispatchSystemOperation maps one allowlisted route operation to an agent command.
func (s *Server) dispatchSystemOperation(w http.ResponseWriter, r *http.Request, target string) {
	commands := map[string]instruction.Command{
		"restart":  instruction.NewCommand(instruction.RestartCommand{}),
		"reboot":   instruction.NewCommand(instruction.RebootCommand{}),
		"shutdown": instruction.NewCommand(instruction.ShutdownCommand{}),
	}
	command, ok := commands[r.PathValue("operation")]
	if !ok {
		writeAPIError(w, http.StatusNotFound, "resource not found")
		return
	}
	s.handleValueCommand(w, r, target, command)
}

// dispatchDesiredChange commits state and event metadata before attempting delivery.
func (s *Server) dispatchDesiredChange(w http.ResponseWriter, r *http.Request, target string, change store.DesiredChange) {
	change.Version = r.Header.Get("X-NeoDSE-Version")
	eventID := generateEventID()
	tenant := r.PathValue("tenantId")
	var records []store.DesiredRecord
	err := s.admit(target, func() error {
		var err error
		if target == broadcastTarget {
			records, err = s.store.PublishScope(r.Context(), tenant, eventID, requestScope(r), change, s.now())
		} else {
			records, err = s.store.UpdateDesiredStates(r.Context(), tenant, eventID, "http-api", []string{target}, change, s.now())
		}
		if err != nil {
			return err
		}
		// A timing-only change lets a running renderer keep its documents.
		apply := ""
		if change.StartAt != nil && change.Content == nil {
			apply = "playback"
		}
		s.enqueueDesired(records, eventID, apply)
		return nil
	})
	if err != nil {
		scopeError(w, err)
	} else if len(records) == 0 {
		w.WriteHeader(http.StatusNoContent)
	} else {
		writeQueuedEvent(w, eventID)
	}
}

// dispatchCommand binds each transient action to the session at admission.
func (s *Server) dispatchCommand(w http.ResponseWriter, r *http.Request, target string, command instruction.Command) {
	tenant, eventID := r.PathValue("tenantId"), generateEventID()
	err := s.admit(target, func() error {
		now := s.now().UTC()
		var records []store.PendingCommand
		var err error
		var sessions map[string]*agentSession
		if target == broadcastTarget {
			s.mu.RLock()
			sessions = maps.Clone(s.sessions)
			s.mu.RUnlock()
			records, err = s.store.ScopeCommand(r.Context(), tenant, eventID, requestScope(r), command, now, func(id string) bool {
				return sessions[id] != nil && sessions[id].tenantID == tenant
			})
		} else {
			session := s.sessionFor(target)
			if session == nil || session.tenantID != tenant {
				return errAgentOffline
			}
			sessions = map[string]*agentSession{target: session}
			records, err = s.store.CreateCommand(r.Context(), tenant, eventID, "http-api", []string{target}, command, now, now.Add(5*time.Minute))
		}
		if err != nil {
			return err
		}
		for _, record := range records {
			session := sessions[record.AgentID]
			s.dispatch.enqueue(record.AgentID, func() { s.deliverToSession(record, session) })
		}
		return nil
	})
	if errors.Is(err, errAgentOffline) {
		writeAPIErrorCode(w, http.StatusConflict, "agent_offline", "agent offline")
	} else if err != nil {
		scopeError(w, err)
	} else {
		writeQueuedEvent(w, eventID)
	}
}

// decodeJSONBody enforces one strict, bounded application/json value.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, destination any) bool {
	return decodeLimitedBody(w, r, destination, 1)
}

func decodeLimitedBody(w http.ResponseWriter, r *http.Request, destination any, mib int64) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeAPIError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, mib<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "request body exceeds "+strconv.FormatInt(mib, 10)+" MiB")
		} else {
			writeAPIError(w, http.StatusBadRequest, "could not read request body")
		}
		return false
	}
	// JSON permits only these ASCII whitespace bytes around a value.
	body = bytes.TrimLeft(body, " \t\r\n")
	if len(body) == 0 || body[0] != '{' {
		writeAPIError(w, http.StatusBadRequest, "request body must contain one JSON object")
		return false
	}
	if err := strictjson.Decode(bytes.NewReader(body), destination); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json")
		return false
	}
	return true
}
