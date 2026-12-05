// SPDX-License-Identifier: AGPL-3.0-or-later

package apispec

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const moduleRoot = "../.."

var specPath = filepath.Join(moduleRoot, "api", "openapi.json")

// TestCommittedSpecIsCurrent fails when api/openapi.json differs from what the
// code generates: regenerate with `go run ./cmd/openapi-gen`.
func TestCommittedSpecIsCurrent(t *testing.T) {
	got, err := Generate(moduleRoot)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v (run go run ./cmd/openapi-gen)", specPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("api/openapi.json is stale; run `go run ./cmd/openapi-gen` and commit the result")
	}
}

func TestGenerateIsDeterministic(t *testing.T) {
	a, err := Generate(moduleRoot)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(moduleRoot)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("two generations differ")
	}
}

// registeredRoutes reads every mux.HandleFunc("METHOD /path", ...) in the
// backend's sources with a plain text scan, independent of the generator.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(moduleRoot, "internal", "backend", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`\bHandleFunc\("((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^"]+)"`)
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	return out
}

func specRoutes(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	for p, item := range doc.Paths {
		for m := range item {
			out = append(out, strings.ToUpper(m)+" "+p)
		}
	}
	sort.Strings(out)
	return out
}

// TestRouteCoverage: every registered route is in the spec, and every spec
// operation is a registered route.
func TestRouteCoverage(t *testing.T) {
	reg := map[string]bool{}
	for _, r := range registeredRoutes(t) {
		if reg[r] {
			t.Errorf("route registered twice: %s", r)
		}
		reg[r] = true
	}
	if len(reg) < 50 {
		t.Fatalf("found only %d registered routes; the scan is broken", len(reg))
	}
	spec := map[string]bool{}
	for _, r := range specRoutes(t) {
		spec[r] = true
		if !reg[r] {
			t.Errorf("spec has %s, which is not registered", r)
		}
	}
	for r := range reg {
		if !spec[r] {
			t.Errorf("registered route %s is missing from the spec", r)
		}
	}
}

// TestRefsResolve: every $ref points at a component schema in the document.
func TestRefsResolve(t *testing.T) {
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		OpenAPI    string `json:"openapi"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI != "3.1.0" {
		t.Errorf("openapi = %q, want 3.1.0", doc.OpenAPI)
	}
	for _, m := range regexp.MustCompile(`"\$ref": "#/components/schemas/([^"]+)"`).FindAllSubmatch(raw, -1) {
		if _, ok := doc.Components.Schemas[string(m[1])]; !ok {
			t.Errorf("unresolved $ref %s", m[1])
		}
	}
}

// TestOperationsAreDescribed: each authenticated operation names its
// security, and each has at least one success response.
func TestOperationsAreDescribed(t *testing.T) {
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Security  []map[string][]string      `json:"security"`
			Role      string                     `json:"x-required-role"`
			Responses map[string]json.RawMessage `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for p, item := range doc.Paths {
		for m, op := range item {
			if op.Role != "" && len(op.Security) == 0 {
				t.Errorf("%s %s requires %s but lists no security", m, p, op.Role)
			}
			ok := false
			for code := range op.Responses {
				if strings.HasPrefix(code, "2") || strings.HasPrefix(code, "3") {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s %s has no success response", m, p)
			}
		}
	}
}

func TestSummaryOf(t *testing.T) {
	for id, want := range map[string]string{
		"listScanFindings":   "List scan findings",
		"listTemplateIDs":    "List template IDs",
		"health":             "Health",
		"get_api_scans_id":   "Get api scans id",
		"exportScanBundleV2": "Export scan bundle V2",
	} {
		if got := summaryOf(id); got != want {
			t.Errorf("summaryOf(%q) = %q, want %q", id, got, want)
		}
	}
}
