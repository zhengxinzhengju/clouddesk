package mgmt

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// Authentication header names accepted on the management plane. Exactly one
// credential is read per request; Authorization wins when both are present.
const (
	headerAuthorization = "Authorization"
	headerAPIKey        = "X-API-Key"
	bearerPrefix        = "bearer "
)

// authRealm is advertised in WWW-Authenticate so browsers prompt correctly.
const authRealm = "clouddesk"

// AuthConfig is the management-plane authentication model.
//
// Threat model (R-4): the API mutates instance lifecycle state, so an
// unauthenticated caller must never reach /api/*. Tokens are injected from
// flags or the environment (CLOUDDESK_API_TOKEN / CLOUDDESK_ADMIN_TOKEN);
// they are never compiled in and never echoed back in a response.
//
// Compatibility: an empty APIToken means "dev mode" — every route is open and
// the caller (cmd/mgmt-server) prints a loud startup warning. That keeps the
// loopback demo and the existing test suite working while making the insecure
// posture explicit rather than accidental.
type AuthConfig struct {
	// APIToken guards the instance and power routes.
	APIToken string
	// AdminToken guards the audit routes. When empty it degrades to APIToken
	// (same privileges); the caller is expected to say so at startup.
	AdminToken string
	// Disabled turns the middleware into a pass-through (dev only).
	Disabled bool
}

// normalize trims whitespace so copy-pasted secrets do not fail comparisons.
func (c AuthConfig) normalize() AuthConfig {
	c.APIToken = strings.TrimSpace(c.APIToken)
	c.AdminToken = strings.TrimSpace(c.AdminToken)
	return c
}

// Enabled reports whether API authentication is active. Either token turns it
// on: configuring only AdminToken must never leave the instance API open (S-1),
// it merely means "audit is protected and everything else has no credential".
func (c AuthConfig) Enabled() bool {
	c = c.normalize()
	return !c.Disabled && (c.APIToken != "" || c.AdminToken != "")
}

// APIGuarded reports whether the instance/power routes have a credential of
// their own. When only AdminToken is configured they do not, and every one of
// them is refused instead of falling through unauthenticated.
func (c AuthConfig) APIGuarded() bool {
	c = c.normalize()
	return c.APIToken != ""
}

// AuditOnly reports the "admin token only" posture.
func (c AuthConfig) AuditOnly() bool {
	c = c.normalize()
	return c.Enabled() && c.APIToken == "" && c.AdminToken != ""
}

// AdminFallsBackToAPIToken reports that audit routes share the API token.
func (c AuthConfig) AdminFallsBackToAPIToken() bool {
	c = c.normalize()
	return c.AdminToken == ""
}

// adminToken returns the effective audit credential.
func (c AuthConfig) adminToken() string {
	c = c.normalize()
	if c.AdminToken != "" {
		return c.AdminToken
	}
	return c.APIToken
}

// Authenticator enforces bearer-token authentication on the API routes.
type Authenticator struct {
	cfg AuthConfig
}

// NewAuthenticator builds the middleware source for a configuration.
func NewAuthenticator(cfg AuthConfig) *Authenticator {
	return &Authenticator{cfg: cfg.normalize()}
}

// Middleware wraps next with the authentication check.
//
// Exemptions: CORS preflights (they cannot carry Authorization by design),
// the probe endpoints /livez, /readyz and the deprecated /healthz alias
// (E-1), and non-/api paths (the static console, which needs no credential to
// be *served* — its calls to /api still need one).
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.cfg.Enabled() || r.Method == http.MethodOptions || publicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		token := requestToken(r)
		if token == "" {
			writeUnauthorized(w, "missing credentials: send Authorization: Bearer <token> or X-API-Key")
			return
		}
		if requiresAdmin(r.URL.Path) {
			// Audit trails are the highest-value read on this plane: they must
			// not be reachable with the everyday instance-management token
			// when a dedicated admin token exists.
			if !constantTimeEqual(token, a.cfg.adminToken()) {
				writeUnauthorized(w, "invalid credentials: the audit endpoint requires the admin token")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if !a.cfg.APIGuarded() {
			// Only an admin token is configured (S-1). The instance API has no
			// credential of its own, so it stays closed: an admin secret must
			// not silently become a management token.
			writeUnauthorized(w, "invalid credentials: the instance API is not configured (APIToken is unset)")
			return
		}
		if constantTimeEqual(token, a.cfg.APIToken) {
			next.ServeHTTP(w, r)
			return
		}
		writeUnauthorized(w, "invalid credentials")
	})
}

// publicPath reports whether a path is exempt from authentication.
func publicPath(path string) bool {
	switch path {
	// Probe endpoints: an orchestrator's probes cannot carry credentials
	// (E-1). /livez and /readyz are the canonical pair; /healthz is the
	// deprecated alias.
	case "", "/", "/index.html", "/app.js", "/styles.css", "/favicon.ico",
		"/livez", "/readyz", "/healthz":
		return true
	}
	// Everything outside /api is static console assets.
	return !strings.HasPrefix(path, "/api/")
}

// requiresAdmin reports whether a path needs the admin token.
func requiresAdmin(path string) bool {
	return strings.HasPrefix(path, "/api/audit")
}

// requestToken extracts the presented credential.
func requestToken(r *http.Request) string {
	if header := strings.TrimSpace(r.Header.Get(headerAuthorization)); header != "" {
		if len(header) > len(bearerPrefix) && strings.EqualFold(header[:len(bearerPrefix)], bearerPrefix) {
			return strings.TrimSpace(header[len(bearerPrefix):])
		}
		return "" // an Authorization header that is not Bearer is not a token
	}
	return strings.TrimSpace(r.Header.Get(headerAPIKey))
}

// constantTimeEqual compares two secrets without leaking their contents
// through timing. Length differences are inherently observable; the content
// comparison is not.
func constantTimeEqual(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// writeUnauthorized writes the uniform 401 body. It never echoes the expected
// token (or its length) so a probe cannot learn anything from the failure.
func writeUnauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="`+authRealm+`"`)
	writeError(w, http.StatusUnauthorized, "unauthorized", message)
}
