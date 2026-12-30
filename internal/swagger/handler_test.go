// File purpose: Verifies the embedded OpenAPI contract and its HTTP response headers.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package swagger

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RealisLux/NeoDSE/internal/protocol"
	"go.yaml.in/yaml/v3"
)

func TestOpenAPISpecificationParses(t *testing.T) {
	var document struct {
		OpenAPI string `yaml:"openapi"`
		Info    struct {
			Version string `yaml:"version"`
		} `yaml:"info"`
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(openAPISpec, &document); err != nil {
		t.Fatalf("parse embedded OpenAPI specification: %v", err)
	}
	if document.OpenAPI != "3.0.3" || document.Info.Version != "1.1.0" {
		t.Fatalf("unexpected OpenAPI metadata: format=%q version=%q", document.OpenAPI, document.Info.Version)
	}
	for _, path := range []string{
		"/healthz",
		"/api/v1/tenants/{tenantId}/agents/{agentId}",
		"/api/v1/tenants/{tenantId}/agents/{agentId}/{operation}",
		"/api/v1/tenants/{tenantId}/events/{eventId}",
		"/api/v1/tenants/{tenantId}/agents/{agentId}/state",
		"/api/v1/tenants/{tenantId}/system/status",
		"/api/v1/tenants/{tenantId}/agents/{agentId}/display/stream",
	} {
		if _, ok := document.Paths[path]; !ok {
			t.Errorf("OpenAPI specification does not document %s", path)
		}
	}

	const base = "/api/v1/tenants/{tenantId}/agents/"
	check := func(method, path string, statuses ...string) {
		t.Helper()
		operation, _ := document.Paths[base+path][method].(map[string]any)
		responses, _ := operation["responses"].(map[string]any)
		for _, status := range statuses {
			if responses[status] == nil {
				t.Errorf("missing %s response for %s %s", status, method, base+path)
			}
		}
	}
	check("post", "{agentId}/proxy/revoke", "202", "204", "404", "500")
	check("put", "broadcast/playlist", "400")
	check("get", "{agentId}/display/stream", "200", "503", "504")
}

func TestPlaylistStartExamplesDoNotScheduleFuturePlayback(t *testing.T) {
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(openAPISpec, &document); err != nil {
		t.Fatalf("parse embedded OpenAPI specification: %v", err)
	}
	if startAt := document.Components.Schemas["PlaylistRequest"].Properties["start_at"]; startAt["example"] != 0 {
		t.Error("PlaylistRequest start_at example must be the immediate value 0")
	}
	syncStartAt := document.Components.Schemas["SyncRequest"].Properties["start_at"]
	if syncStartAt["example"] != "2026-09-21T15:00" {
		t.Errorf("SyncRequest start_at example must be a controller-local date and time")
	}
	if _, ok := syncStartAt["format"]; ok {
		t.Error("SyncRequest start_at must not use RFC 3339 date-time format for a local time")
	}
}

// TestCanonicalTimestampSchemaDocumentsPublicFormat verifies exact response timestamp precision and zone.
func TestCanonicalTimestampSchemaDocumentsPublicFormat(t *testing.T) {
	var document struct {
		Components struct {
			Schemas map[string]map[string]any `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(openAPISpec, &document); err != nil {
		t.Fatal(err)
	}
	timestamp := document.Components.Schemas["CanonicalTimestamp"]
	if timestamp["format"] != "date-time" || timestamp["pattern"] != `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$` || timestamp["example"] != "2026-08-31T18:05:42Z" {
		t.Fatalf("canonical timestamp schema=%#v", timestamp)
	}
}

// TestAgentStateSchemaDocumentsReportedFields checks current protocol, labels, and not-yet-reported timestamps.
func TestAgentStateSchemaDocumentsReportedFields(t *testing.T) {
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]map[string]any `yaml:"properties"`
				OneOf      []map[string]any          `yaml:"oneOf"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(openAPISpec, &document); err != nil {
		t.Fatal(err)
	}
	properties := document.Components.Schemas["AgentState"].Properties
	if properties["protocol"]["example"] != protocol.Version {
		t.Fatalf("documented agent protocol=%v, current=%d", properties["protocol"]["example"], protocol.Version)
	}
	if friendlyName := properties["friendly_name"]; friendlyName["type"] != "string" || friendlyName["maxLength"] != 32 {
		t.Fatalf("friendly_name schema=%#v", friendlyName)
	}
	if properties["started_at"]["$ref"] != "#/components/schemas/AgentReportedTimestamp" {
		t.Fatal("agent startup timestamp does not allow an unreported value")
	}
	timestamp, ok := properties["timestamp"]["allOf"].([]any)
	var reportedTimestamp map[string]any
	if ok && len(timestamp) == 1 {
		reportedTimestamp, _ = timestamp[0].(map[string]any)
	}
	if reportedTimestamp["$ref"] != "#/components/schemas/AgentReportedTimestamp" {
		t.Fatal("agent status timestamp does not allow an unreported value")
	}
	var canonical, empty bool
	for _, branch := range document.Components.Schemas["AgentReportedTimestamp"].OneOf {
		canonical = canonical || branch["$ref"] == "#/components/schemas/CanonicalTimestamp"
		values, ok := branch["enum"].([]any)
		empty = empty || (ok && branch["type"] == "string" && len(values) == 1 && values[0] == "")
	}
	if !canonical || !empty {
		t.Fatal("reported timestamp must accept canonical UTC and empty values")
	}
}

// Unquoted commas in flow mappings can silently create extra YAML fields.
func checkResponses(t *testing.T, where string, responses map[string]any) {
	t.Helper()
	if len(responses) == 0 {
		t.Errorf("%s has no responses", where)
	}
	for status, raw := range responses {
		response, _ := raw.(map[string]any)
		description, _ := response["description"].(string)
		if description == "" && response["$ref"] == nil {
			t.Errorf("%s %s needs a description or reference", where, status)
		}
		for key := range response {
			switch key {
			case "$ref", "description", "content", "headers", "links":
			default:
				if !strings.HasPrefix(key, "x-") {
					t.Errorf("%s %s has an unexpected response field %q", where, status, key)
				}
			}
		}
	}
}

func TestOpenAPIReferencesAndAuthenticatedOperations(t *testing.T) {
	var root yaml.Node
	if err := yaml.Unmarshal(openAPISpec, &root); err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := root.Decode(&document); err != nil {
		t.Fatal(err)
	}

	// Inspect scalar spelling before decoding loses YAML quoting.
	var walk func(*yaml.Node)
	walk = func(node *yaml.Node) {
		if node.Kind == yaml.ScalarNode && node.Style == 0 && (node.Value == "on" || node.Value == "off") {
			t.Errorf("line %d: quote %q to avoid a YAML 1.1 boolean", node.Line, node.Value)
		}
		for i, child := range node.Content {
			if node.Kind == yaml.MappingNode && i%2 == 0 && child.Value == "$ref" {
				if ref := node.Content[i+1].Value; !openAPIReferenceExists(document, ref) {
					t.Errorf("line %d: unresolved OpenAPI reference %q", child.Line, ref)
				}
			}
			walk(child)
		}
	}
	walk(&root)

	components, _ := document["components"].(map[string]any)
	shared, _ := components["responses"].(map[string]any)
	checkResponses(t, "components", shared)
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI paths are unavailable")
	}
	for path, rawPath := range paths {
		pathItem, ok := rawPath.(map[string]any)
		if !ok {
			t.Errorf("invalid path item %s", path)
			continue
		}
		for _, method := range []string{"get", "post", "put", "patch", "delete"} {
			rawOperation, exists := pathItem[method]
			if !exists {
				continue
			}
			operation, _ := rawOperation.(map[string]any)
			responses, _ := operation["responses"].(map[string]any)
			checkResponses(t, method+" "+path, responses)
			if !strings.HasPrefix(path, "/api/") {
				continue
			}
			if _, ok := responses["401"]; !ok && !(path == "/api/v1/auth/session" && method == "get") {
				t.Errorf("authenticated operation %s %s does not document 401", method, path)
			}
			// Tenant discovery and storage checks precede every scoped route.
			if strings.Contains(path, "{tenantId}") {
				for _, status := range []string{"403", "404", "503"} {
					if _, ok := responses[status]; !ok {
						t.Errorf("tenant operation %s %s does not document %s", method, path, status)
					}
				}
			}
		}
	}
}

// openAPIReferenceExists follows one local component reference in the parsed contract.
func openAPIReferenceExists(document map[string]any, ref string) bool {
	if !strings.HasPrefix(ref, "#/") {
		return false
	}
	var current any = document
	for segment := range strings.SplitSeq(strings.TrimPrefix(ref, "#/"), "/") {
		segment = strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
		mapping, ok := current.(map[string]any)
		if !ok {
			return false
		}
		current, ok = mapping[segment]
		if !ok {
			return false
		}
	}
	return true
}

func TestOpenAPIRoute(t *testing.T) {
	mux := http.NewServeMux()
	RegisterRoutes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/openapi.yaml", nil))
	if w.Code != http.StatusOK || w.Body.String() != string(openAPISpec) || w.Header().Get("Content-Type") != "application/vnd.oai.openapi;version=3.0.3" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected specification response %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/openapi.yaml", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unexpected method status %d", w.Code)
	}
}
