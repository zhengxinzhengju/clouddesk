package mgmt

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// docEndpointColumns are the four endpoint columns of the documented
// behaviour matrix, in table order.
var docEndpointColumns = []string{
	"GET /api/instances", "POST …/power", "GET /api/audit", "GET /healthz",
}

// docStatusCodeRe extracts the documented status code from a matrix cell
// ("**401** (never a management token)" → 401).
var docStatusCodeRe = regexp.MustCompile(`\d{3}`)

// TestDocSync_AuthMatrixMatchesArchitectureDoc locks the documented behaviour
// matrix to the implementation (E-5, closing the N-1 gap a): the table in
// docs/ARCHITECTURE.md is really read and parsed, then compared cell by cell
// against the executable matrix (n1MatrixRows). A unilateral doc edit — or a
// code change that drifts from the doc — turns this test red with the exact
// posture/credential/endpoint cell that disagrees; a missing or re-formatted
// table fails loudly instead of silently passing.
func TestDocSync_AuthMatrixMatchesArchitectureDoc(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "ARCHITECTURE.md"))
	if err != nil {
		t.Fatalf("docs/ARCHITECTURE.md must exist next to the module (doc↔code lock): %v", err)
	}
	docRows := parseDocAuthMatrix(t, string(raw))

	doc := map[string][4]int{}
	for _, row := range docRows {
		key := docRowKey(t, row.posture, row.credential)
		if _, dup := doc[key]; dup {
			t.Errorf("behaviour matrix row %q / %q appears twice in docs/ARCHITECTURE.md", row.posture, row.credential)
		}
		doc[key] = row.statuses
	}

	code := map[string][4]int{}
	for _, row := range n1MatrixRows() {
		key := docRowKey(t, row.posture, row.credential)
		if _, dup := code[key]; dup {
			t.Errorf("executable matrix row %q / %q appears twice", row.posture, row.credential)
		}
		code[key] = [4]int{
			row.want[docPathInstances],
			row.want[docPathPower],
			row.want[docPathAudit],
			row.want[docPathHealthz],
		}
	}

	for key, want := range code {
		got, ok := doc[key]
		if !ok {
			t.Errorf("behaviour matrix row %s exists in code but is missing from docs/ARCHITECTURE.md", key)
			continue
		}
		for i, endpoint := range docEndpointColumns {
			if got[i] != want[i] {
				t.Errorf("behaviour matrix cell %s / %s: docs/ARCHITECTURE.md says %d, the implementation says %d",
					key, endpoint, got[i], want[i])
			}
		}
	}
	for key := range doc {
		if _, ok := code[key]; !ok {
			t.Errorf("behaviour matrix row %s is documented in docs/ARCHITECTURE.md but has no executable row (drift)", key)
		}
	}
}

// docMatrixRow is one parsed row of the documented behaviour matrix.
type docMatrixRow struct {
	posture    string
	credential string
	statuses   [4]int
}

// parseDocAuthMatrix extracts the "four postures × four endpoints" behaviour
// matrix from the architecture doc. Parsing is tolerant — separator rows are
// skipped, cells are trimmed, a continuation row inherits the posture above —
// but a missing table, a changed column count or a cell without a status code
// fails the test (that is the point: format drift must be loud).
func parseDocAuthMatrix(t *testing.T, doc string) []docMatrixRow {
	t.Helper()
	lines := strings.Split(doc, "\n")
	start := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "|") &&
			strings.Contains(line, "Posture") && strings.Contains(line, "Credential") &&
			strings.Contains(line, "/api/instances") && strings.Contains(line, "/api/audit") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("behaviour matrix header row not found in docs/ARCHITECTURE.md (table deleted or columns renamed?)")
	}

	var rows []docMatrixRow
	for i := start + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			if len(rows) > 0 {
				break // end of the table
			}
			continue // prose between the header and the first data row
		}
		if !strings.HasPrefix(trimmed, "|") {
			if len(rows) > 0 {
				break // end of the table
			}
			continue
		}
		cells := splitDocRow(trimmed)
		if isSeparatorRow(cells) {
			continue
		}
		if len(cells) != 6 {
			t.Fatalf("behaviour matrix row %q has %d cells, want 6 (table format drifted?)", trimmed, len(cells))
		}
		var row docMatrixRow
		row.posture, row.credential = cells[0], cells[1]
		if row.posture == "" { // visual continuation of the posture above
			if len(rows) == 0 {
				t.Fatalf("behaviour matrix row %q has no posture", trimmed)
			}
			row.posture = rows[len(rows)-1].posture
		}
		for j, cell := range cells[2:] {
			status, err := parseDocStatus(cell)
			if err != nil {
				t.Fatalf("behaviour matrix cell %q (row %q / %q) has no status code: %v",
					cell, row.posture, row.credential, err)
			}
			row.statuses[j] = status
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		t.Fatal("behaviour matrix table found but contains no rows in docs/ARCHITECTURE.md")
	}
	return rows
}

// splitDocRow splits one markdown table row into its cells, dropping the
// empty pieces at the table edges and trimming each cell.
func splitDocRow(line string) []string {
	parts := strings.Split(line, "|")
	if len(parts) > 0 && strings.TrimSpace(parts[0]) == "" {
		parts = parts[1:]
	}
	if len(parts) > 0 && strings.TrimSpace(parts[len(parts)-1]) == "" {
		parts = parts[:len(parts)-1]
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// isSeparatorRow reports whether a row is a markdown separator (|---|---|…).
func isSeparatorRow(cells []string) bool {
	for _, cell := range cells {
		for _, ch := range cell {
			if ch != '-' && ch != ':' && ch != ' ' {
				return false
			}
		}
	}
	return true
}

// parseDocStatus extracts the leading three-digit status code from a matrix
// cell, tolerating bold/backtick markup and trailing annotations.
func parseDocStatus(cell string) (int, error) {
	clean := stripDocMarkup(cell)
	match := docStatusCodeRe.FindString(clean)
	if match == "" {
		return 0, fmt.Errorf("no 3-digit status in %q", cell)
	}
	return strconv.Atoi(match)
}

// docRowKey builds the canonical comparison key for one matrix row, so doc
// wording ("**API only** (`APIToken` set…)", "none / anything") and code
// wording ("API only", "none") land on the same key.
func docRowKey(t *testing.T, posture, credential string) string {
	t.Helper()
	return normalizeDocPosture(t, posture) + " / " + normalizeDocCredential(t, credential)
}

// normalizeDocPosture canonicalises a posture cell to one of the five
// documented postures.
func normalizeDocPosture(t *testing.T, posture string) string {
	t.Helper()
	clean := stripDocMarkup(posture)
	switch {
	case strings.Contains(clean, "auth-disabled"):
		return "auth-disabled"
	case strings.Contains(clean, "dev"):
		return "dev"
	case strings.Contains(clean, "api only"):
		return "api-only"
	case strings.Contains(clean, "audit only"):
		return "audit-only"
	case strings.Contains(clean, "dual token"):
		return "dual token"
	default:
		t.Fatalf("unrecognised posture %q in the behaviour matrix (doc↔code lock)", posture)
		return ""
	}
}

// normalizeDocCredential canonicalises a credential cell.
func normalizeDocCredential(t *testing.T, credential string) string {
	t.Helper()
	clean := stripDocMarkup(credential)
	switch {
	case strings.Contains(clean, "none"):
		return "none"
	case strings.Contains(clean, "apitoken"):
		return "APIToken"
	case strings.Contains(clean, "admintoken"):
		return "AdminToken"
	case strings.Contains(clean, "other"):
		return "any other secret"
	case strings.Contains(clean, "anything"):
		return "anything"
	default:
		t.Fatalf("unrecognised credential %q in the behaviour matrix (doc↔code lock)", credential)
		return ""
	}
}

// stripDocMarkup removes bold/backtick markdown, lowercases and trims a cell.
func stripDocMarkup(cell string) string {
	replacer := strings.NewReplacer("*", "", "`", "")
	return strings.ToLower(strings.TrimSpace(replacer.Replace(cell)))
}
