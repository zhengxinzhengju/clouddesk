package mgmt

import (
	"net/http"
	"testing"
)

// authMatrixRow is one row of the documented behaviour matrix in
// docs/ARCHITECTURE.md ("Behaviour matrix" under Security & persistence).
type authMatrixRow struct {
	posture    string
	credential string
	config     AuthConfig
	header     map[string]string
	want       map[string]int
}

// TestRegression_N1_AuthMatrixMatchesDocumentation makes the documented matrix
// executable: every row of docs/ARCHITECTURE.md is asserted here, so the doc and
// the implementation cannot drift apart again (N-1).
func TestRegression_N1_AuthMatrixMatchesDocumentation(t *testing.T) {
	instances := "/api/instances"
	power := "/api/instances/inst-1/power"
	audit := "/api/audit"
	healthz := "/healthz"

	rows := []authMatrixRow{
		{
			posture: "dev (no token)", credential: "none",
			config: AuthConfig{},
			header: nil,
			want:   map[string]int{instances: 200, power: 200, audit: 200, healthz: 200},
		},
		{
			posture: "API only", credential: "none",
			config: AuthConfig{APIToken: testAPIToken},
			header: nil,
			want:   map[string]int{instances: 401, power: 401, audit: 401, healthz: 200},
		},
		{
			posture: "API only", credential: "APIToken",
			config: AuthConfig{APIToken: testAPIToken},
			header: bearer(testAPIToken),
			want:   map[string]int{instances: 200, power: 200, audit: 200, healthz: 200},
		},
		{
			posture: "API only", credential: "any other secret",
			config: AuthConfig{APIToken: testAPIToken},
			header: bearer("other-secret"),
			want:   map[string]int{instances: 401, power: 401, audit: 401, healthz: 200},
		},
		{
			posture: "audit only", credential: "none",
			config: AuthConfig{AdminToken: testAdminToken},
			header: nil,
			want:   map[string]int{instances: 401, power: 401, audit: 401, healthz: 200},
		},
		{
			posture: "audit only", credential: "AdminToken",
			config: AuthConfig{AdminToken: testAdminToken},
			header: bearer(testAdminToken),
			want:   map[string]int{instances: 401, power: 401, audit: 200, healthz: 200},
		},
		{
			posture: "dual token", credential: "none",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: nil,
			want:   map[string]int{instances: 401, power: 401, audit: 401, healthz: 200},
		},
		{
			posture: "dual token", credential: "APIToken",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: bearer(testAPIToken),
			want:   map[string]int{instances: 200, power: 200, audit: 401, healthz: 200},
		},
		{
			posture: "dual token", credential: "AdminToken",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: bearer(testAdminToken),
			want:   map[string]int{instances: 401, power: 401, audit: 200, healthz: 200},
		},
		{
			posture: "auth-disabled", credential: "anything",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken, Disabled: true},
			header: bearer("any"),
			want:   map[string]int{instances: 200, power: 200, audit: 200, healthz: 200},
		},
	}

	for _, row := range rows {
		registry, _, _, ts := newSecServer(t, APIConfig{Auth: row.config})
		if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
			t.Fatalf("%s/%s: RegisterWithID failed: %v", row.posture, row.credential, err)
		}
		for path, want := range row.want {
			method := http.MethodGet
			var body any
			if path == power {
				method = http.MethodPost
				body = map[string]string{"action": "on", "requestId": "n1-" + row.credential}
			}
			status, payload, _ := secRequest(t, ts, method, path, row.header, body)
			if status != want {
				t.Errorf("%s / %s: %s %s = %d, want %d (%v)",
					row.posture, row.credential, method, path, status, want, payload)
			}
		}
		ts.Close()
	}
}
