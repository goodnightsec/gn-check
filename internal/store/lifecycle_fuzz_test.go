package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/goodnightsec/gn-check/internal/types"
)

// FuzzPrepareOccurrence feeds arbitrary Nuclei result lines to the
// record-local projection computed before a finding is written. The line comes
// from a scanned target's responses, so it is untrusted: projection must never
// panic, and every value it accepts must be storable as PostgreSQL TEXT/JSONB
// (valid UTF-8, no NUL) and must derive a stable dedup key.
func FuzzPrepareOccurrence(f *testing.F) {
	for _, seed := range []string{
		`{"template-id":"cve-x","type":"http","host":"scanme.invalid","matched-at":"https://scanme.invalid:8443/a","info":{"name":"X","severity":"high","tags":["cve"],"classification":{"cve-id":["CVE-2026-0001"],"cwe-id":["CWE-79"]}},"matcher-name":"m","extractor-name":"e","extracted-results":["b","a"]}`,
		`{"template-id":"nul\u0000id","matched-at":"tcp://192.0.2.1:22","info":{"name":"\u0000"},"extracted-results":["\u0000"]}`,
		`{"template-id":"a","extracted-results":"not-a-list","matcher-name":7}`,
		`{"template-id":"a","x":1e999}`,
		`{"template-id":"a"} {"template-id":"b"}`,
		"{\"template-id\":\"\xff\xfe\"}",
		`{}`,
		`[]`,
		`null`,
		``,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var nf types.NucleiFinding
		if json.Unmarshal(raw, &nf) != nil {
			return // the ingest reader skips lines that don't parse
		}
		prep, err := prepareOccurrence(nf, raw)
		if err != nil {
			var recordErr *FindingRecordError
			if !errors.As(err, &recordErr) {
				t.Fatalf("prepareOccurrence error is not a FindingRecordError: %v", err)
			}
			return
		}
		again, err := prepareOccurrence(nf, raw)
		if err != nil || again.key != prep.key || again.discriminator != prep.discriminator {
			t.Fatalf("projection is not deterministic: %q/%q vs %q/%q (%v)",
				prep.key, prep.discriminator, again.key, again.discriminator, err)
		}
		if !json.Valid(prep.rawProjection) {
			t.Fatalf("raw projection is not JSON: %s", prep.rawProjection)
		}
		if strings.Contains(string(prep.rawProjection), `\u0000`) {
			t.Fatalf("raw projection keeps a NUL escape: %s", prep.rawProjection)
		}
		texts := []string{
			prep.key, prep.matcherName, prep.extractorName, prep.rawLine, prep.endpointKey,
			prep.f.TemplateID, prep.f.Type, prep.f.Host, prep.f.MatchedAt, prep.f.Info.Name, prep.f.Info.Severity,
		}
		texts = append(texts, prep.extractedResults...)
		texts = append(texts, prep.f.Info.Tags...)
		texts = append(texts, prep.f.CVEs()...)
		if prep.f.Info.Classification != nil {
			texts = append(texts, prep.f.Info.Classification.CWEID...)
		}
		for _, s := range texts {
			if strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
				t.Fatalf("value %q is not storable as PostgreSQL TEXT", s)
			}
		}
	})
}
