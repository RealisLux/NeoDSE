// File purpose: Canonicalizes proxy targets and authorizes agent egress against SQLite policy.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"

	"github.com/RealisLux/NeoDSE/internal/destination"
	"github.com/RealisLux/NeoDSE/internal/keyderivation"
	"github.com/RealisLux/NeoDSE/internal/proxyauth"
	"github.com/RealisLux/NeoDSE/internal/strictjson"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

// proxyAuthorizeHandler authenticates the proxy and agent before exact SQLite policy lookup.
func (s *Server) proxyAuthorizeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	internalToken, err := proxyauth.InternalToken(s.config.Server.ProxyInternalPSK)
	if err != nil || !hmac.Equal([]byte(r.Header.Get("X-NeoDSE-Proxy-Token")), []byte(internalToken)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.authorizeOrigin(w, r, "")
}

// deviceAuthorizeHandler can only check the calling display's own grants.
// It neither selects the display's route nor opens a content connection.
func (s *Server) deviceAuthorizeHandler(w http.ResponseWriter, r *http.Request) {
	key, ok := s.allowedDevice(r)
	if !ok {
		http.Error(w, "device unauthorized", http.StatusForbidden)
		return
	}
	s.authorizeOrigin(w, r, key)
}

// authorizeOrigin checks the live session token and current playlist policy
// for both the trusted proxy and an individually authenticated display.
func (s *Server) authorizeOrigin(w http.ResponseWriter, r *http.Request, deviceCredential string) {
	mediaType, _, mediaTypeErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaTypeErr != nil || mediaType != "application/json" {
		http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req wire.AuthorizeRequest
	if err := strictjson.Decode(http.MaxBytesReader(w, r.Body, 64<<10), &req); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "request body exceeds 64 KiB", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.AgentID == "" || req.Host == "" || req.Port == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if req.Scheme != "http" && req.Scheme != "https" {
		http.Error(w, "invalid scheme", http.StatusBadRequest)
		return
	}
	if deviceCredential != "" && req.AgentID != r.PathValue("id") {
		http.Error(w, "device unauthorized", http.StatusForbidden)
		return
	}
	session := s.authenticatedSession(r.Context(), req.AgentID)
	if session == nil || (deviceCredential != "" && session.credential != deviceCredential) ||
		len(session.keys[keyderivation.ProxyClient]) != keyderivation.KeyBytes ||
		!hmac.Equal([]byte(req.Token), []byte(hex.EncodeToString(session.keys[keyderivation.ProxyClient]))) {
		writeJSON(w, http.StatusOK, wire.AuthorizeResponse{Authenticated: false})
		return
	}
	key, err := destination.Canonical(req.Scheme, req.Host, req.Port)
	if err != nil {
		http.Error(w, "invalid target", http.StatusBadRequest)
		return
	}
	allowed, err := s.store.ProxyAllowed(r.Context(), session.tenantID, req.AgentID, key)
	if err != nil {
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, wire.AuthorizeResponse{
		Authenticated: true,
		Allowed:       allowed,
	})
}
