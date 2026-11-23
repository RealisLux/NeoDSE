// File purpose: Serves pinned offline Swagger assets and the authoritative OpenAPI contract.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package swagger embeds and serves NeoDSE's OpenAPI specification and
// vendored Swagger UI without runtime filesystem or network dependencies.
package swagger

import (
	"bytes"
	_ "embed"
	"net/http"

	"github.com/RealisLux/NeoDSE/internal/webasset"
)

//go:embed openapi.yaml
var openAPISpec []byte

//go:embed index.html
var swaggerHTML []byte

//go:embed swagger-init.js
var swaggerInitJS []byte

//go:embed vendor/swagger-ui.css
var swaggerCSS []byte

//go:embed vendor/swagger-ui-bundle.js
var swaggerBundleJS []byte

//go:embed vendor/LICENSE
var swaggerLicense []byte

//go:embed vendor/swagger-ui-bundle.js.LICENSE.txt
var swaggerBundleNotices []byte

//go:embed vendor/THIRD-PARTY-NOTICES
var swaggerSupplementalNotices []byte

// RegisterRoutes adds the embedded API specification and offline Swagger UI
// endpoints to mux.
func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/docs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		http.Redirect(w, r, "/docs/", http.StatusTemporaryRedirect)
	})
	const policy = "default-src 'self'; connect-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	mux.Handle("/docs/{$}", webasset.Handler(swaggerHTML, webasset.HTML, webasset.NoStore, policy))
	mux.Handle("/docs/swagger-init.js", webasset.Handler(swaggerInitJS, webasset.JavaScript, webasset.NoStore, ""))
	mux.Handle("/docs/swagger-ui.css", webasset.Handler(swaggerCSS, "text/css; charset=utf-8", webasset.CacheDay, ""))
	mux.Handle("/docs/swagger-ui-bundle.js", webasset.Handler(swaggerBundleJS, webasset.JavaScript, webasset.CacheDay, ""))
	notices := bytes.Join([][]byte{swaggerLicense, swaggerBundleNotices, swaggerSupplementalNotices}, []byte("\n\n"))
	mux.Handle("/docs/swagger-ui-bundle.js.LICENSE.txt", webasset.Handler(notices, "text/plain; charset=utf-8", webasset.CacheDay, ""))
	mux.HandleFunc("/openapi.yaml", openAPIHandler)
}

// openAPIHandler serves the embedded contract without cache or remote validation.
func openAPIHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}

	w.Header().Set("Content-Type", "application/vnd.oai.openapi;version=3.0.3")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(openAPISpec)
}

// writeMethodNotAllowed rejects a method with the Allow header that RFC 9110 requires.
func writeMethodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", http.MethodGet)
	w.WriteHeader(http.StatusMethodNotAllowed)
}
