package mgmt

import (
	"net/http"
	"strings"
)

// apiRoute is one management-plane route: verb, ServeMux pattern and handler
// constructor. The table is the single source of truth for both registration
// and the JSON 404/405 fallback (D-10), so the two can never drift apart.
type apiRoute struct {
	method  string
	pattern string
	handler func(*API) http.HandlerFunc
}

// apiRoutes returns the API route table.
func apiRoutes() []apiRoute {
	return []apiRoute{
		{http.MethodGet, "/api/instances", func(a *API) http.HandlerFunc { return a.handleListInstances }},
		{http.MethodGet, "/api/instances/{id}", func(a *API) http.HandlerFunc { return a.handleGetInstance }},
		{http.MethodPost, "/api/instances/{id}/power", func(a *API) http.HandlerFunc { return a.handlePower }},
		{http.MethodPost, "/api/instances/{id}/agent-ready", func(a *API) http.HandlerFunc { return a.handleAgentReady }},
		{http.MethodPost, "/api/instances/{id}/shutdown-complete", func(a *API) http.HandlerFunc { return a.handleShutdownComplete }},
		{http.MethodGet, "/api/audit", func(a *API) http.HandlerFunc { return a.handleAudit }},
	}
}

// registerAPIRoutes wires the table plus the JSON fallback for /api/.
func registerAPIRoutes(mux *http.ServeMux, api *API) {
	for _, route := range apiRoutes() {
		mux.HandleFunc(route.method+" "+route.pattern, route.handler(api))
	}
	// "/api" is registered explicitly so the mux cannot answer it with a 307
	// redirect to "/api/" (which would itself be a 404): both spellings are the
	// same JSON miss.
	mux.HandleFunc("/api", api.handleAPIFallback)
	// Everything else under /api/ must answer JSON. Without this the static
	// file server's catch-all would reply with an HTML 404 for API typos,
	// which no console or CLI can parse (D-10).
	mux.HandleFunc("/api/", api.handleAPIFallback)
}

// staticOrAPIMiss delegates to the console handler, but keeps API-shaped paths
// on the JSON error path. ServeMux matches in *escaped* form, so a request for
// "/api%2Finstances" never reaches the "/api/" tree and used to fall through to
// the static 404 ("no_static_assets"), which is a misleading answer for an API
// caller (D-10).
func (a *API) staticOrAPIMiss(root http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if looksLikeAPIPath(r.URL.EscapedPath()) {
			writeError(w, http.StatusNotFound, "not_found", "no API route matches "+r.URL.Path)
			return
		}
		root.ServeHTTP(w, r)
	})
}

// looksLikeAPIPath reports whether an escaped path is an /api URL, including
// encoded forms such as "/api%2Finstances".
func looksLikeAPIPath(escaped string) bool {
	lowered := strings.ToLower(strings.ReplaceAll(escaped, "%2f", "/"))
	return lowered == "/api" || strings.HasPrefix(lowered, "/api/")
}

// handleAPIFallback distinguishes "wrong method" (405 + Allow) from "unknown
// path" (404) and always answers with the uniform JSON error body.
func (a *API) handleAPIFallback(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	allowed := []string(nil)
	if !strings.HasSuffix(path, "/") {
		allowed = allowedMethodsFor(path)
	}
	if len(allowed) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "no API route matches "+path)
		return
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed",
		r.Method+" is not allowed on "+path+"; allowed: "+strings.Join(allowed, ", "))
}

// allowedMethodsFor returns the verbs registered for a concrete path.
func allowedMethodsFor(path string) []string {
	var allowed []string
	for _, route := range apiRoutes() {
		if patternMatches(route.pattern, path) {
			allowed = append(allowed, route.method)
		}
	}
	return allowed
}

// patternMatches reports whether a ServeMux pattern with single-segment
// {wildcards} matches a concrete path. The table never uses "{name...}" tails.
func patternMatches(pattern, path string) bool {
	want := splitPath(pattern)
	got := splitPath(path)
	if len(want) != len(got) || len(want) == 0 {
		return false
	}
	for i, segment := range want {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			if got[i] == "" {
				return false
			}
			continue
		}
		if segment != got[i] {
			return false
		}
	}
	return true
}

// splitPath splits a slash path into its non-empty segments.
func splitPath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}
