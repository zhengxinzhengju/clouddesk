package mgmt

import (
	"fmt"
	"net/http"
	"strconv"
)

// handleAudit queries the audit log with optional filters.
func (a *API) handleAudit(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	filter := AuditFilter{
		InstanceID: query.Get("instanceID"),
		Type:       AuditEventType(query.Get("type")),
	}
	var err error
	if filter.Limit, err = parseIntParam(query.Get("limit")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "limit must be an integer")
		return
	}
	if filter.Offset, err = parseIntParam(query.Get("offset")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "offset must be an integer")
		return
	}
	if filter.SinceMs, err = parseInt64Param(query.Get("sinceMs")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "sinceMs must be an integer")
		return
	}
	if filter.UntilMs, err = parseInt64Param(query.Get("untilMs")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "untilMs must be an integer")
		return
	}
	if filter.Type != "" && !validAuditType(filter.Type) {
		writeError(w, http.StatusBadRequest, "invalid_request", "unknown audit type "+string(filter.Type))
		return
	}
	writeJSON(w, http.StatusOK, a.audit.Query(filter))
}

// parseIntParam parses an optional int query parameter (empty means 0).
func parseIntParam(value string) (int, error) {
	if value == "" {
		return 0, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("mgmt: parse %q: %w", value, err)
	}
	return parsed, nil
}

// parseInt64Param parses an optional int64 query parameter (empty means 0).
func parseInt64Param(value string) (int64, error) {
	if value == "" {
		return 0, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("mgmt: parse %q: %w", value, err)
	}
	return parsed, nil
}

// validAuditType reports whether t is one of the defined audit event types.
func validAuditType(t AuditEventType) bool {
	switch t {
	case AuditSessionConnect, AuditSessionDisconnect, AuditPowerOn, AuditPowerOff, AuditSessionKick:
		return true
	default:
		return false
	}
}
