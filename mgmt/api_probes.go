package mgmt

import (
	"net/http"
	"time"
)

// Probe endpoints (E-1, formerly known limitation #9): /healthz used to double
// as liveness and readiness, so a degraded store (503) made a Kubernetes
// liveness probe restart the process — a restart cannot repair a disk, so the
// pod would loop into a restart storm. The semantics are now split:
//
//   - GET /livez  — liveness only: always 200 {"status":"alive"}, no
//     dependency checks of any kind. A restart is never the right response to
//     a degraded store, so this endpoint never reports one.
//   - GET /readyz — readiness: 200 {"status":"ok"} while the state store is
//     healthy, 503 {"status":"degraded","store":…} when it is not, so an
//     orchestrator stops routing traffic but keeps the process alive (the
//     audit trail and reads stay observable, S-4).
//   - GET /healthz — deprecated alias of /readyz: identical status and body,
//     plus Deprecation/Sunset/Warning response headers, kept for existing
//     dashboards and probes.
//
// Kubernetes wiring: livenessProbe → /livez, readinessProbe → /readyz. All
// three are exempt from token authentication (probes cannot carry
// credentials); see Authenticator.Middleware.
//
// healthzSunset is the documented removal date for the /healthz alias. It is
// rendered through http.TimeFormat so the weekday is always correct.
var healthzSunset = time.Date(2028, time.December, 31, 23, 59, 59, 0, time.UTC).Format(http.TimeFormat)

// registerProbeRoutes wires the three probe endpoints onto the mux. /livez
// and /readyz are new; /healthz keeps its historical 200/503 contract (S-4)
// unchanged and only gains deprecation signalling.
func registerProbeRoutes(mux *http.ServeMux, api *API) {
	mux.HandleFunc("GET /livez", api.handleLivez)
	mux.HandleFunc("GET /readyz", api.handleReadyz)
	mux.HandleFunc("GET /healthz", api.handleHealth)
}

// handleLivez answers liveness: the process is up and its HTTP loop is
// serving, which is all a liveness probe may conclude. It deliberately does
// not consult the store: a degraded store must lead to "stop routing
// traffic" (/readyz 503), never to "restart the pod" (E-1).
func (a *API) handleLivez(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "alive"})
}

// handleReadyz answers readiness: a degraded store cannot be trusted with
// replay after a restart, so the plane stops accepting traffic (S-4) while
// the process itself stays alive for inspection.
func (a *API) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if degraded, reason := a.power.Degraded(); degraded {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "degraded",
			"store":  reason,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleHealth is the deprecated alias of /readyz: byte-identical status and
// body, plus the deprecation contract so clients notice before the endpoint
// is removed. New clients must use /readyz (readiness) or /livez (liveness).
func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Deprecation", "true")
	w.Header().Set("Sunset", healthzSunset)
	w.Header().Set("Warning", `299 - "GET /healthz is deprecated; use GET /readyz (readiness) or GET /livez (liveness)"`)
	a.handleReadyz(w, r)
}
