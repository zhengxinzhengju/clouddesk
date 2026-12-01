package mgmt

import (
	"net/http"
	"strings"
)

// DefaultCORSOrigins is the loopback whitelist used when none is configured.
// Entries are scheme + host; a port suffix on the request origin is matched by
// prefix, so "http://localhost:5173" is allowed by "http://localhost".
var DefaultCORSOrigins = []string{"http://localhost", "http://127.0.0.1"}

// corsAllowMethods lists the verbs the console needs.
const corsAllowMethods = "GET, POST, OPTIONS"

// corsAllowHeaders lists request headers the console may send. Authorization
// and X-API-Key are required by the auth middleware; X-Actor is the audit
// actor override.
const corsAllowHeaders = "Content-Type, X-Actor, Authorization, X-API-Key"

// corsMaxAgeSeconds caches preflight results for 10 minutes.
const corsMaxAgeSeconds = "600"

// CORSConfig is the browser-origin policy of the management plane.
//
// R-4: the previous "Access-Control-Allow-Origin: *" let any web page drive
// the API with the operator's ambient credentials. The default is now an
// explicit loopback whitelist; AllowAll exists for local debugging only and
// must be reported loudly at startup.
type CORSConfig struct {
	// Origins is the whitelist ("scheme://host", port optional). nil selects
	// DefaultCORSOrigins; an explicitly empty slice denies every origin.
	Origins []string
	// AllowAll echoes "*" instead of the request origin (dev only).
	AllowAll bool
}

// originsOrDefault resolves the whitelist; nil means "use the default".
func (c CORSConfig) originsOrDefault() []string {
	if c.Origins == nil {
		return DefaultCORSOrigins
	}
	return c.Origins
}

// allowed reports whether a request origin is whitelisted.
//
// Matching is exact on scheme+host, plus a port suffix rule so that a single
// "http://localhost" entry covers every dev port. The port must be numeric:
// "http://localhost.evil.example" and "http://localhost:5173.evil.example" are
// therefore *not* covered by "http://localhost".
func (c CORSConfig) allowed(origin string) bool {
	origin = normalizeOrigin(origin)
	if origin == "" {
		return false
	}
	for _, entry := range c.originsOrDefault() {
		entry = normalizeOrigin(entry)
		if entry == "" {
			continue
		}
		if origin == entry {
			return true
		}
		if rest, ok := strings.CutPrefix(origin, entry+":"); ok && isPort(rest) {
			return true
		}
	}
	return false
}

// isPort reports whether s is a non-empty run of decimal digits.
func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// normalizeOrigin lowercases the scheme/host and drops a trailing slash.
func normalizeOrigin(origin string) string {
	origin = strings.TrimSpace(strings.ToLower(origin))
	return strings.TrimRight(origin, "/")
}

// NewCORSMiddleware builds the CORS layer for a configuration.
//
// Behaviour:
//   - whitelisted origin  -> echo that exact origin + Vary: Origin (never "*")
//   - other origin        -> no CORS headers at all (the browser blocks it)
//   - OPTIONS             -> 204 with the preflight grant when whitelisted
func NewCORSMiddleware(cfg CORSConfig) func(http.Handler) http.Handler {
	allowAll := cfg.AllowAll
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := normalizeOrigin(r.Header.Get("Origin"))
			// The response body/headers depend on the request origin whether or
			// not the origin is granted, so shared caches must key on it
			// unconditionally (otherwise a granted variant can be replayed to a
			// different origin).
			w.Header().Add("Vary", "Origin")
			granted := false
			switch {
			case origin == "":
				// Same-origin or non-browser client: nothing to negotiate.
			case allowAll:
				w.Header().Set("Access-Control-Allow-Origin", "*")
				granted = true
			case cfg.allowed(origin):
				// Echo the exact origin rather than "*" so the grant is
				// scoped to the caller and stays correct with credentials.
				w.Header().Set("Access-Control-Allow-Origin", origin)
				granted = true
			}
			if granted {
				w.Header().Set("Access-Control-Allow-Methods", corsAllowMethods)
				w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
				w.Header().Set("Access-Control-Max-Age", corsMaxAgeSeconds)
			}
			if r.Method == http.MethodOptions {
				// Preflights are answered here, before (and regardless of) the
				// authentication layer: browsers never attach Authorization to
				// an OPTIONS preflight.
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
