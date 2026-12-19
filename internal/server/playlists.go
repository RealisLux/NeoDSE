// File purpose: Manages reusable playlists and selective publication within one tenant.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/RealisLux/NeoDSE/internal/store"
)

func (s *Server) listPlaylists(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.Playlists(r.Context(), r.PathValue("tenantId"))
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "playlist library unavailable")
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) publishPlaylist(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Playlist store.Playlist `json:"playlist"`
		Copies   []string       `json:"copies,omitempty"`
	}
	if !decodeJSONBody(w, r, &request) {
		return
	}
	eventID := generateEventID()
	saved, records, err := s.store.PublishPlaylist(r.Context(), r.PathValue("tenantId"), eventID, request.Playlist, request.Copies, time.Now().UTC())
	if err != nil {
		playlistError(w, err)
		return
	}
	response := map[string]any{"playlist": saved}
	status := http.StatusOK
	if len(records) > 0 {
		for _, record := range records {
			_ = s.publishDesiredState(record, eventID)
		}
		response["event_id"] = eventID
		status = http.StatusAccepted
	}
	writeJSON(w, status, response)
}

func (s *Server) deletePlaylist(w http.ResponseWriter, r *http.Request) {
	revision, err := strconv.ParseUint(r.URL.Query().Get("revision"), 10, 63)
	if err != nil || revision == 0 {
		writeAPIError(w, http.StatusBadRequest, "playlist revision required")
		return
	}
	if err := s.store.DeletePlaylist(r.Context(), r.PathValue("tenantId"), r.PathValue("playlistId"), revision); err != nil {
		playlistError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func playlistError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, http.StatusConflict, "playlist name in use or playlist changed. Refresh the library and try again")
	case errors.Is(err, store.ErrInvalidState):
		writeAPIError(w, http.StatusBadRequest, "invalid playlist or display selection")
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "display not found")
	default:
		writeAPIError(w, http.StatusServiceUnavailable, "playlist library unavailable")
	}
}
