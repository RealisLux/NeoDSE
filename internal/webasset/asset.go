// File purpose: Serves embedded web assets with explicit caching and content type.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package webasset serves the embedded operator interface and documentation assets.
package webasset

import (
	_ "embed"
	"net/http"
)

// LogoPNG contains the canonical NeoDSE logo.
//
//go:embed logo.png
var LogoPNG []byte

const (
	NoStore    = "no-store"
	CacheDay   = "public, max-age=86400"
	JavaScript = "application/javascript; charset=utf-8"
	HTML       = "text/html; charset=utf-8"
)

// Handler serves the asset on GET and applies the HTML policy when supplied.
func Handler(body []byte, mediaType, cache, policy string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		header := w.Header()
		header.Set("Content-Type", mediaType)
		header.Set("Cache-Control", cache)
		header.Set("X-Content-Type-Options", "nosniff")
		if policy != "" {
			header.Set("Content-Security-Policy", policy)
		}
		_, _ = w.Write(body)
	}
}
