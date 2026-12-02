package mgmt

import (
	"net/http"
	"testing"
)

// docPath* are the four endpoint classes of the documented behaviour matrix;
// docsync_test.go locks the doc table and these rows together cell by cell.
const (
	docPathInstances = "/api/instances"
	docPathPower     = "/api/instances/inst-1/power"
	docPathAudit     = "/api/audit"
	docPathHealthz   = "/healthz"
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

// n1MatrixRows is the executable copy of the documented behaviour matrix
// (four postures × four endpoint classes). TestRegression_N1 runs every row
// against a real server; TestDocSync_AuthMatrixMatchesArchitectureDoc
// compares the same rows against the markdown table, so doc and
// implementation cannot drift apart (N-1 / E-5).
func n1MatrixRows() []authMatrixRow {
	return []authMatrixRow{
		{
			posture: "dev (no token)", credential: "none",
			config: AuthConfig{},
			header: nil,
			want:   map[string]int{docPathInstances: 200, docPathPower: 200, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "API only", credential: "none",
			config: AuthConfig{APIToken: testAPIToken},
			header: nil,
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 401, docPathHealthz: 200},
		},
		{
			posture: "API only", credential: "APIToken",
			config: AuthConfig{APIToken: testAPIToken},
			header: bearer(testAPIToken),
			want:   map[string]int{docPathInstances: 200, docPathPower: 200, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "API only", credential: "any other secret",
			config: AuthConfig{APIToken: testAPIToken},
			header: bearer("other-secret"),
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 401, docPathHealthz: 200},
		},
		{
			posture: "audit only", credential: "none",
			config: AuthConfig{AdminToken: testAdminToken},
			header: nil,
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 401, docPathHealthz: 200},
		},
		{
			posture: "audit only", credential: "AdminToken",
			config: AuthConfig{AdminToken: testAdminToken},
			header: bearer(testAdminToken),
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "dual token", credential: "none",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: nil,
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 401, docPathHealthz: 200},
		},
		{
			posture: "dual token", credential: "APIToken",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: bearer(testAPIToken),
			want:   map[string]int{docPathInstances: 200, docPathPower: 200, docPathAudit: 401, docPathHealthz: 200},
		},
		{
			posture: "dual token", credential: "AdminToken",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: bearer(testAdminToken),
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "auth-disabled", credential: "anything",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken, Disabled: true},
			header: bearer("any"),
			want:   map[string]int{docPathInstances: 200, docPathPower: 200, docPathAudit: 200, docPathHealthz: 200},
		},
	}
}

// runAuthMatrixRows drives every row against a real server: one server per
// posture, one request per documented endpoint cell.
func runAuthMatrixRows(t *testing.T, rows []authMatrixRow, prefix string) {
	t.Helper()
	for _, row := range rows {
		registry, _, _, ts := newSecServer(t, APIConfig{Auth: row.config})
		if _, err := registry.RegisterWithID("inst-1", "desk-1"); err != nil {
			t.Fatalf("%s/%s: RegisterWithID failed: %v", row.posture, row.credential, err)
		}
		requestNo := 0
		for path, want := range row.want {
			method := http.MethodGet
			var body any
			if path == docPathPower {
				method = http.MethodPost
				requestNo++
				body = map[string]string{"action": "on", "requestId": prefix + "-" + row.posture + "-" + string(rune('a'+requestNo))}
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

// TestRegression_N1_AuthMatrixMatchesDocumentation makes the documented matrix
// executable: every row of docs/ARCHITECTURE.md is asserted here, so the doc and
// the implementation cannot drift apart again (N-1).
func TestRegression_N1_AuthMatrixMatchesDocumentation(t *testing.T) {
	runAuthMatrixRows(t, n1MatrixRows(), "n1")
}

// TestRegression_N1_XAPIKeyMatrixRows closes the credential-form gap (E-4):
// the documented matrix above is all-Bearer, but the API also accepts
// X-API-Key. The invariant must hold for that form too — in particular, an
// admin key presented as X-API-Key never unlocks the instance routes, and the
// audit-only posture stays audit-only.
func TestRegression_N1_XAPIKeyMatrixRows(t *testing.T) {
	apiKey := func(token string) map[string]string {
		return map[string]string{"X-API-Key": token}
	}
	rows := []authMatrixRow{
		{
			posture: "dev (no token)", credential: "X-API-Key: anything",
			config: AuthConfig{},
			header: apiKey("whatever"),
			want:   map[string]int{docPathInstances: 200, docPathPower: 200, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "API only", credential: "X-API-Key: correct token",
			config: AuthConfig{APIToken: testAPIToken},
			header: apiKey(testAPIToken),
			want:   map[string]int{docPathInstances: 200, docPathPower: 200, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "API only", credential: "X-API-Key: wrong token",
			config: AuthConfig{APIToken: testAPIToken},
			header: apiKey("other-secret"),
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 401, docPathHealthz: 200},
		},
		{
			posture: "audit only", credential: "X-API-Key: admin key",
			config: AuthConfig{AdminToken: testAdminToken},
			header: apiKey(testAdminToken),
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "dual token", credential: "X-API-Key: admin key",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: apiKey(testAdminToken),
			want:   map[string]int{docPathInstances: 401, docPathPower: 401, docPathAudit: 200, docPathHealthz: 200},
		},
		{
			posture: "dual token", credential: "X-API-Key: API key",
			config: AuthConfig{APIToken: testAPIToken, AdminToken: testAdminToken},
			header: apiKey(testAPIToken),
			want:   map[string]int{docPathInstances: 200, docPathPower: 200, docPathAudit: 401, docPathHealthz: 200},
		},
	}
	runAuthMatrixRows(t, rows, "n1x")
}
