package mgmt

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
)

// apiMaxBodyBytes caps REST request bodies.
const apiMaxBodyBytes = 64 * 1024

// APIConfig configures the management-plane HTTP surface.
type APIConfig struct {
	// StaticDir serves the web console at "/" when non-empty.
	StaticDir string
	// CORS is the browser-origin policy (zero value = loopback whitelist).
	CORS CORSConfig
	// Auth is the token model (zero value = dev mode, no authentication).
	Auth AuthConfig
}

// API serves the management plane REST API (JSON) and, optionally, the web
// console as static assets. It uses only the standard library.
type API struct {
	registry *InstanceRegistry
	power    *PowerManager
	audit    *AuditLog
	auth     *Authenticator
	cors     func(http.Handler) http.Handler
	mux      *http.ServeMux
}

// NewAPI builds the handler set with the default security posture: a loopback
// CORS whitelist, and authentication that stays off only while no token is
// configured (dev mode). registry, power and audit are required; staticDir is
// optional (served at "/" when non-empty).
func NewAPI(registry *InstanceRegistry, power *PowerManager, audit *AuditLog, staticDir string) (*API, error) {
	return NewAPIWithConfig(APIConfig{StaticDir: staticDir}, registry, power, audit)
}

// NewAPIWithConfig builds the handler set from an explicit configuration.
func NewAPIWithConfig(cfg APIConfig, registry *InstanceRegistry, power *PowerManager, audit *AuditLog) (*API, error) {
	if registry == nil || power == nil || audit == nil {
		return nil, fmt.Errorf("mgmt: api requires registry, power manager and audit log")
	}
	api := &API{
		registry: registry,
		power:    power,
		audit:    audit,
		auth:     NewAuthenticator(cfg.Auth),
		cors:     NewCORSMiddleware(cfg.CORS),
		mux:      http.NewServeMux(),
	}
	staticDir := cfg.StaticDir
	api.mux.HandleFunc("GET /healthz", api.handleHealth)
	registerAPIRoutes(api.mux, api)
	var root http.Handler = http.HandlerFunc(api.handleRoot)
	if staticDir != "" {
		info, err := os.Stat(staticDir)
		if err != nil {
			return nil, fmt.Errorf("mgmt: static directory %q: %w", staticDir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("mgmt: static path %q is not a directory", staticDir)
		}
		root = http.FileServer(http.Dir(staticDir))
	}
	api.mux.Handle("/", api.staticOrAPIMiss(root))
	return api, nil
}

// Handler returns the HTTP handler. CORS wraps authentication so that a 401
// body stays readable by a whitelisted browser origin; the route table runs
// last. CORS answers OPTIONS preflights itself, and authentication exempts
// /healthz plus the static console assets.
func (a *API) Handler() http.Handler {
	inner := a.auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ServeMux resolves escaped slashes before matching, so a request for
		// "/api%2Finstances" would fall through to its own plain-text 404.
		// Keep API-shaped spellings on the JSON error path (D-10).
		escaped := strings.ToLower(r.URL.EscapedPath())
		if strings.Contains(escaped, "%2f") && looksLikeAPIPath(escaped) {
			writeError(w, http.StatusNotFound, "not_found", "no API route matches "+r.URL.Path)
			return
		}
		a.mux.ServeHTTP(w, r)
	}))
	return a.cors(inner)
}

// errorResponse is the uniform API error body.
type errorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// instanceView is the REST representation of one instance.
type instanceView struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	State             string `json:"state"`
	StateChangedAtMs  int64  `json:"stateChangedAtMs"`
	CreatedAtMs       int64  `json:"createdAtMs"`
	LastConnectedAtMs int64  `json:"lastConnectedAtMs,omitempty"`
	FailureReason     string `json:"failureReason,omitempty"`
}

// powerRequest is the POST /api/instances/{id}/power body.
type powerRequest struct {
	Action    string `json:"action"`
	RequestID string `json:"requestId"`
}

// powerResponse reports the accepted (or rejected) power command plus the
// resulting instance state.
type powerResponse struct {
	Accepted         bool   `json:"accepted"`
	RequestID        string `json:"requestId"`
	InstanceID       string `json:"instanceId"`
	Action           string `json:"action"`
	State            string `json:"state"`
	StateChangedAtMs int64  `json:"stateChangedAtMs"`
	IdempotentReplay bool   `json:"idempotentReplay"`
	Message          string `json:"message,omitempty"`
}

// writeJSON writes a JSON response.
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// writeError writes the uniform error body.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorResponse{Code: code, Message: message})
}

// handleHealth reports liveness. A degraded store turns it into a 503: the
// process is alive but a restart would silently re-execute commands that were
// never persisted (S-4).
func (a *API) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if degraded, reason := a.power.Degraded(); degraded {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "degraded",
			"store":  reason,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// requireHealthyStore refuses a mutating request while persistence is degraded:
// a command that cannot be recorded must not be reported as accepted (S-4).
func (a *API) requireHealthyStore(w http.ResponseWriter) bool {
	degraded, reason := a.power.Degraded()
	if !degraded {
		return true
	}
	writeError(w, http.StatusServiceUnavailable, "persistence_unavailable",
		"power commands are unavailable while the state store is degraded: "+reason)
	return false
}

// handleRoot answers when no static assets are configured.
func (a *API) handleRoot(w http.ResponseWriter, _ *http.Request) {
	writeError(w, http.StatusNotFound, "no_static_assets", "static assets are not configured on this server")
}

// handleListInstances returns every registered instance.
func (a *API) handleListInstances(w http.ResponseWriter, _ *http.Request) {
	views := a.registry.List()
	out := make([]instanceView, 0, len(views))
	for _, view := range views {
		out = append(out, a.toInstanceView(view))
	}
	writeJSON(w, http.StatusOK, map[string]any{"instances": out, "total": len(out)})
}

// handleGetInstance returns one instance.
func (a *API) handleGetInstance(w http.ResponseWriter, r *http.Request) {
	instance, err := a.registry.Get(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	state, at := instance.State()
	writeJSON(w, http.StatusOK, instanceView{
		ID:                instance.ID,
		Name:              instance.Name,
		State:             state.String(),
		StateChangedAtMs:  at.UnixMilli(),
		CreatedAtMs:       instance.CreatedAt.UnixMilli(),
		LastConnectedAtMs: a.lastConnectedMs(instance.ID),
		FailureReason:     instance.FailureReason(),
	})
}

// handlePower applies an idempotent power command.
func (a *API) handlePower(w http.ResponseWriter, r *http.Request) {
	if !a.requireHealthyStore(w) {
		return
	}
	instanceID := r.PathValue("id")
	var req powerRequest
	if err := decodeBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.RequestID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "requestId is required")
		return
	}
	if len(req.RequestID) > maxRequestIDBytes {
		// Refused before the dedup table or the instance is touched (M-3), and
		// the message deliberately does not echo the supplied key.
		writeError(w, http.StatusBadRequest, "invalid_request_id",
			fmt.Sprintf("requestId must be 1..%d bytes", maxRequestIDBytes))
		return
	}
	var command PowerCommand
	action := strings.ToLower(req.Action)
	switch action {
	case "on":
		command = PowerCommandOn
	case "off":
		command = PowerCommandOff
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", `action must be "on" or "off"`)
		return
	}
	instance, err := a.registry.Get(instanceID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	var result *PowerResult
	if command == PowerCommandOn {
		result, err = a.power.PowerOn(instanceID, req.RequestID)
	} else {
		result, err = a.power.PowerOff(instanceID, req.RequestID)
	}
	if err != nil || result == nil || !result.Accepted {
		// Rejected (illegal transition), or a replay of a previously rejected
		// requestId: keep the first outcome's status code so a client can never
		// mistake a failure for a success.
		resp := a.buildPowerResponse(instance, req.RequestID, action, false)
		if result != nil {
			resp.Message = result.Err
			resp.IdempotentReplay = result.Replayed
		}
		writeJSON(w, http.StatusConflict, resp)
		return
	}
	// The manager decides atomically whether this requestId is the first one
	// (PowerResult.Replayed), so the audit record is written exactly once even
	// when identical requests race.
	if !result.Replayed {
		eventType := AuditPowerOn
		if command == PowerCommandOff {
			eventType = AuditPowerOff
		}
		a.audit.RecordEvent(eventType, instanceID, actorOf(r), clientIP(r), "requestId="+req.RequestID)
	}
	resp := a.buildPowerResponse(instance, req.RequestID, action, true)
	resp.IdempotentReplay = result.Replayed
	writeJSON(w, http.StatusOK, resp)
}

// handleAgentReady applies the agent readiness report (boot completion).
func (a *API) handleAgentReady(w http.ResponseWriter, r *http.Request) {
	if !a.requireHealthyStore(w) {
		return
	}
	instance, err := a.registry.Get(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if err := a.power.ReportAgentReady(instance.ID); err != nil {
		a.writeStateConflict(w, instance, err)
		return
	}
	a.writeInstanceState(w, instance)
}

// handleShutdownComplete applies the shutdown confirmation (agent ack or
// timeout fallback); exposed for demos and the web console.
func (a *API) handleShutdownComplete(w http.ResponseWriter, r *http.Request) {
	if !a.requireHealthyStore(w) {
		return
	}
	instance, err := a.registry.Get(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if err := a.power.ConfirmShutdown(instance.ID); err != nil {
		a.writeStateConflict(w, instance, err)
		return
	}
	a.writeInstanceState(w, instance)
}

// toInstanceView maps a registry snapshot to the REST shape.
func (a *API) toInstanceView(view InstanceView) instanceView {
	out := instanceView{
		ID:               view.ID,
		Name:             view.Name,
		State:            view.State.String(),
		StateChangedAtMs: view.StateChangedAt.UnixMilli(),
		CreatedAtMs:      view.CreatedAt.UnixMilli(),
	}
	out.LastConnectedAtMs = a.lastConnectedMs(view.ID)
	if instance, err := a.registry.Get(view.ID); err == nil {
		out.FailureReason = instance.FailureReason()
	}
	return out
}

// lastConnectedMs returns the newest session.connect timestamp of an instance.
func (a *API) lastConnectedMs(instanceID string) int64 {
	result := a.audit.Query(AuditFilter{InstanceID: instanceID, Type: AuditSessionConnect, Limit: 1})
	if len(result.Events) == 0 {
		return 0
	}
	return result.Events[0].TimestampMs
}

// buildPowerResponse snapshots the instance state for a power reply.
func (a *API) buildPowerResponse(instance *Instance, requestID, action string, accepted bool) powerResponse {
	state, at := instance.State()
	return powerResponse{
		Accepted:         accepted,
		RequestID:        requestID,
		InstanceID:       instance.ID,
		Action:           action,
		State:            state.String(),
		StateChangedAtMs: at.UnixMilli(),
	}
}

// writeStateConflict reports a rejected state transition (409).
func (a *API) writeStateConflict(w http.ResponseWriter, instance *Instance, err error) {
	state, at := instance.State()
	writeJSON(w, http.StatusConflict, map[string]any{
		"code":             "conflict",
		"message":          err.Error(),
		"instanceId":       instance.ID,
		"state":            state.String(),
		"stateChangedAtMs": at.UnixMilli(),
	})
}

// writeInstanceState reports the instance state after a successful event.
func (a *API) writeInstanceState(w http.ResponseWriter, instance *Instance) {
	state, at := instance.State()
	writeJSON(w, http.StatusOK, map[string]any{
		"instanceId":       instance.ID,
		"state":            state.String(),
		"stateChangedAtMs": at.UnixMilli(),
	})
}

// decodeBody decodes a bounded JSON request body.
func decodeBody(r *http.Request, target any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, apiMaxBodyBytes))
	if err != nil {
		return fmt.Errorf("cannot read body: %w", err)
	}
	if len(body) == 0 {
		return fmt.Errorf("body must not be empty")
	}
	if err := json.Unmarshal(body, target); err != nil {
		return fmt.Errorf("body must be valid JSON: %w", err)
	}
	return nil
}

// actorOf extracts the acting user from the request.
func actorOf(r *http.Request) string {
	if actor := strings.TrimSpace(r.Header.Get("X-Actor")); actor != "" {
		return actor
	}
	return "api"
}

// clientIP returns the remote IP without the port.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
