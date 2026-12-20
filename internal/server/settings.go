// File purpose: Administers tenant display settings and delivers updates to authenticated devices.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/protocol"
	"github.com/RealisLux/NeoDSE/internal/settings"
	"github.com/RealisLux/NeoDSE/internal/store"
)

func (s *Server) displaySettings(w http.ResponseWriter, r *http.Request) {
	tenant, id := r.PathValue("tenantId"), r.PathValue("agentId")
	var cfg store.DisplaySettings
	var err error
	if r.Method == http.MethodPut {
		var req struct {
			Version   string             `json:"version"`
			Overrides settings.Overrides `json:"overrides"`
			Name      *string            `json:"friendly_name"`
		}
		if !decodeJSONBody(w, r, &req) {
			return
		}
		if req.Name != nil {
			*req.Name = strings.TrimSpace(*req.Name)
		}
		cfg, err = s.store.SaveSettings(r.Context(), tenant, id, req.Version, req.Overrides, req.Name)
		if err == nil {
			fields := make([]string, 0, len(req.Overrides))
			for k := range req.Overrides {
				fields = append(fields, k)
			}
			slices.Sort(fields)
			p, _ := principalFor(r)
			s.logAPIOutcome(r, p.ServiceAccountID, http.StatusOK, "overrides", fields, "name_set", req.Name != nil)
			s.queueSettings(tenant, id)
		}
	} else {
		cfg, err = s.store.Settings(r.Context(), tenant, id)
	}
	if errors.Is(err, settings.ErrInvalid) {
		writeAPIError(w, http.StatusBadRequest, "invalid settings or unavailable sound")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeAPIError(w, http.StatusConflict, "settings changed, reload before saving")
		return
	}
	if err != nil {
		writeTenantError(w, err)
		return
	}
	if id != "" {
		if session := s.authenticatedSession(r.Context(), id); session != nil && session.tenantID == tenant {
			cfg.Status = session.report.Load()
			if cfg.Status == nil {
				cfg.Status = &settings.Report{}
			}
		}
	}
	writeJSON(w, http.StatusOK, cfg)
}

// Coalesce concurrent edits. A notification never carries settings or trusts
// a caller-provided target list. The worker reads the latest committed state.
func (s *Server) queueSettings(tenant, id string) {
	s.mu.RLock()
	if id != "" {
		if session := s.sessions[id]; session != nil && session.tenantID == tenant {
			session.settingsDirty.Store(true)
		}
	} else {
		for _, session := range s.sessions {
			if session.tenantID == tenant {
				session.settingsDirty.Store(true)
			}
		}
	}
	s.mu.RUnlock()
	select {
	case s.settingsChanged <- struct{}{}:
	default:
	}
}

func (s *Server) runSettings(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.settingsChanged:
		}
		pending := map[string]*agentSession{}
		s.mu.RLock()
		for id, session := range s.sessions {
			if session.settingsDirty.Swap(false) {
				pending[id] = session
			}
		}
		s.mu.RUnlock()
		// A slow WebSocket should not hold up every other display.
		var workers sync.WaitGroup
		slots := make(chan struct{}, 8)
		for id, session := range pending {
			select {
			case <-ctx.Done():
				workers.Wait()
				return
			case slots <- struct{}{}:
				workers.Go(func() {
					defer func() { <-slots }()
					s.pushSettings(id, session)
				})
			}
		}
		workers.Wait()
	}
}

func (s *Server) pushSettings(id string, session *agentSession) {
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
	if s.sessionFor(id) != session {
		return
	}
	ctx, cancel := boundedStoreContext()
	defer cancel()
	cfg, err := s.store.Settings(ctx, session.tenantID, id)
	if err != nil {
		s.resetAgentConnection(id, session)
		return
	}
	if cfg.Revision == session.settingsSent {
		return
	}
	session.nextSend++
	m := protocol.Settings{Protocol: protocol.Version, AgentID: id, SessionID: session.id, Sequence: session.nextSend, Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Snapshot: cfg.Snapshot}
	m.Signature, err = protocol.SignSettings(m, session.keys[keyderivation.TransportCommand])
	if err != nil || s.sendFrame(id, session.connectionID, "settings", m) != nil {
		s.resetAgentConnection(id, session)
		return
	}
	session.settingsSent = cfg.Revision
}

func (s *Server) soundLibrary(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("tenantId")
	if r.Method == http.MethodGet {
		items, err := s.store.Sounds(r.Context(), tenant)
		if err != nil {
			writeTenantError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
		return
	}
	var req struct {
		Name string `json:"name"`
		WAV  []byte `json:"wav"`
	}
	if !decodeLimitedBody(w, r, &req, 3) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !validPairingText(req.Name, 96) || !settings.ValidWAV(req.WAV) {
		writeAPIError(w, http.StatusBadRequest, "use a name and a mono or stereo 16-bit PCM WAV at 44100 Hz, up to ten seconds")
		return
	}
	item, err := s.store.AddSound(r.Context(), tenant, req.Name, req.WAV)
	if errors.Is(err, store.ErrConflict) {
		writeAPIError(w, http.StatusConflict, "duplicate sound, duplicate name or library full")
		return
	}
	if err != nil {
		writeTenantError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) soundItem(w http.ResponseWriter, r *http.Request) {
	tenant, key := r.PathValue("tenantId"), r.PathValue("soundId")
	if !settings.Custom(key) {
		writeAPIError(w, http.StatusNotFound, "unknown sound")
		return
	}
	if r.Method == http.MethodDelete {
		err := s.store.DeleteSound(r.Context(), tenant, key)
		if errors.Is(err, store.ErrConflict) {
			writeAPIError(w, http.StatusConflict, "unassign this sound before deleting it")
			return
		}
		if err != nil {
			writeTenantError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.serveWAV(w, r, tenant, "", key)
}

func (s *Server) deviceSound(w http.ResponseWriter, r *http.Request) {
	id, key := r.PathValue("id"), r.PathValue("soundId")
	fingerprint, ok := s.allowedDevice(r)
	if !ok || !settings.Custom(key) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	session := s.authenticatedSession(r.Context(), id)
	if session == nil || session.credential != fingerprint || session.id != r.Header.Get("X-NeoDSE-Session") {
		http.Error(w, "control session required", http.StatusForbidden)
		return
	}
	s.serveWAV(w, r, session.tenantID, id, key)
}

func (s *Server) serveWAV(w http.ResponseWriter, r *http.Request, tenant, id, key string) {
	ctx, cancel := context.WithTimeout(r.Context(), storeOperationTimeout)
	defer cancel()
	data, err := s.store.Sound(ctx, tenant, id, key)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "unknown sound")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "audio/wav")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}
