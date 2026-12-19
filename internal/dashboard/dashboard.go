// File purpose: Serves the NeoDSE operator dashboard without external assets.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package dashboard embeds the browser-based NeoDSE operator console.
package dashboard

import (
	"embed"
	"net/http"

	"github.com/RealisLux/NeoDSE/internal/webasset"
)

const dashboardContentSecurityPolicy = "default-src 'self'; img-src 'self' data:; media-src blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

//go:embed index.html
var indexHTML []byte

//go:embed dashboard.css
var stylesheet []byte

//go:embed fleet.svg
var fleetSVG []byte

//go:embed app.js playlists.js admin.js settings.js api.js events.js diagnostics.js display.js
var scripts embed.FS

// RegisterRoutes installs the dashboard at the server root. Authentication is
// performed by the API calls issued from the page, so opening the page itself
// never exposes control data.
func RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("/{$}", webasset.Handler(indexHTML, webasset.HTML, webasset.NoStore, dashboardContentSecurityPolicy))
	mux.Handle("/dashboard/dashboard.css", webasset.Handler(stylesheet, "text/css; charset=utf-8", webasset.NoStore, ""))
	mux.Handle("/dashboard/fleet.svg", webasset.Handler(fleetSVG, "image/svg+xml", webasset.CacheDay, ""))
	mux.Handle("/dashboard/logo.png", webasset.Handler(webasset.LogoPNG, "image/png", webasset.CacheDay, ""))
	for _, name := range []string{"app.js", "playlists.js", "admin.js", "settings.js", "api.js", "events.js", "diagnostics.js", "display.js"} {
		source, err := scripts.ReadFile(name)
		if err != nil {
			panic(err) // All modules are required at build time.
		}
		mux.Handle("/dashboard/"+name, webasset.Handler(source, webasset.JavaScript, webasset.NoStore, ""))
	}
}
