// File purpose: Serves the embedded OpenAPI contract.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

// Package swagger exposes the controller API specification offline.
package swagger

import (
	_ "embed"
	"net/http"

	"github.com/RealisLux/NeoDSE/internal/webasset"
)

//go:embed openapi.yaml
var openAPISpec []byte

func RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("/openapi.yaml", webasset.Handler(openAPISpec, "application/vnd.oai.openapi;version=3.0.3", webasset.NoStore, ""))
}
