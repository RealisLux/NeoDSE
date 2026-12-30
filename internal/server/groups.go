// File purpose: Manages display groups and reads their saved configuration.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/RealisLux/NeoDSE/internal/store"
)

func requestScope(r *http.Request) store.Scope {
	query := r.URL.Query()
	rev, err := strconv.ParseInt(query.Get("revision"), 10, 64)
	if err != nil || len(query["revision"]) != 1 {
		rev = 0
	}
	return store.Scope{GroupID: r.PathValue("groupId"), Revision: rev}
}

func scopeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errDispatchBusy):
		writeAPIError(w, http.StatusServiceUnavailable, "delivery queue unavailable")
	case errors.Is(err, store.ErrInvalidState):
		writeAPIError(w, 400, "invalid group, empty target or invalid configuration")
	case errors.Is(err, store.ErrNotFound):
		writeAPIError(w, 404, "display or group not found")
	case errors.Is(err, store.ErrConflict):
		writeAPIError(w, 409, "target or configuration changed, name in use or missing playlist. Refresh and review the target")
	default:
		writeAPIError(w, 503, "display configuration unavailable")
	}
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.store.Groups(r.Context(), r.PathValue("tenantId"))
	if err != nil {
		scopeError(w, err)
		return
	}
	writeJSON(w, 200, groups)
}

func (s *Server) writeGroup(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("tenantId")
	q := requestScope(r)
	if r.Method == http.MethodDelete {
		if err := s.store.DeleteGroup(r.Context(), tenant, q); err != nil {
			scopeError(w, err)
			return
		}
		w.WriteHeader(204)
		return
	}
	var input struct {
		Name    string            `json:"name"`
		Members []string          `json:"members"`
		From    map[string]string `json:"from,omitempty"`
	}
	if !decodeJSONBody(w, r, &input) {
		return
	}
	event := generateEventID()
	var group store.Group
	err := s.admit(broadcastTarget, func() error {
		var records []store.DesiredRecord
		var err error
		group, records, err = s.store.SaveGroup(r.Context(), tenant, store.Group{ID: q.GroupID, Revision: q.Revision, Name: input.Name, Members: input.Members}, input.From, event, s.now())
		if err == nil {
			if len(records) > 0 {
				auditFields(w, "event_id", event)
			}
			s.enqueueDesired(records, event)
		}
		return err
	})
	if err != nil {
		scopeError(w, err)
		return
	}
	status := 200
	if r.Method == http.MethodPost {
		status = 201
	}
	if status == http.StatusCreated {
		auditFields(w, "group_id", group.ID)
	}
	writeJSON(w, status, group)
}

func (s *Server) scopeState(w http.ResponseWriter, r *http.Request) {
	state, err := s.store.ScopeState(r.Context(), r.PathValue("tenantId"), requestScope(r))
	if err != nil {
		scopeError(w, err)
		return
	}
	p, _ := principalFor(r)
	if !p.has(capContent) && !p.has(capTenant) {
		state.PlaylistCompliance = nil
	}
	if !p.has(capContent) {
		state.Content, state.MixedContent, state.ContentVersion = nil, false, ""
	}
	if !p.has(capSchedules) {
		state.Schedule, state.MixedSchedule, state.ScheduleVersion = nil, false, ""
	}
	writeJSON(w, 200, state)
}
