package backend

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/goodnightsec/gn-check/internal/types"
)

// FuzzScanFindingLines feeds arbitrary bytes to the Nuclei JSONL results
// reader the orchestrator ingests from a node. The stream is shaped by the
// scanned targets, so it is untrusted: the reader must never panic, must
// honour the count cap, and must hand emit one parsed record per line.
func FuzzScanFindingLines(f *testing.F) {
	for _, seed := range []string{
		`{"template-id":"cve-x","type":"http","host":"scanme.invalid","matched-at":"https://scanme.invalid/","info":{"name":"X","severity":"high","tags":["cve"],"classification":{"cve-id":["CVE-2026-0001"]}}}` + "\n",
		`{"template-id":"a"}` + "\r\n" + `{"template-id":"b"}`,
		"\n\n{}\n",
		`{"template-id":1}` + "\n" + `not json` + "\n" + `{"template-id":"ok"}`,
		`{"info":{"tags":"not-a-list"}}`,
		`{"template-id":"a"} {"template-id":"b"}`,
		"\r",
		"",
	} {
		f.Add([]byte(seed), uint8(3))
	}
	f.Fuzz(func(t *testing.T, data []byte, maxCount uint8) {
		var emitted int
		ingested, skipped, details, err := scanFindingLinesWithDetails(bytes.NewReader(data), int64(len(data)), int(maxCount),
			func(nf types.NucleiFinding, raw []byte) error {
				emitted++
				if bytes.ContainsAny(raw, "\n") {
					t.Fatalf("record %q spans more than one line", raw)
				}
				var again types.NucleiFinding
				if err := json.Unmarshal(raw, &again); err != nil {
					t.Fatalf("emitted record does not parse: %v", err)
				}
				return nil
			})
		if ingested != emitted {
			t.Fatalf("ingested = %d, emit called %d times", ingested, emitted)
		}
		if ingested > int(maxCount) {
			t.Fatalf("ingested %d findings past the %d cap", ingested, maxCount)
		}
		if skipped < 0 || len(details) > maxFindingSkipDetails {
			t.Fatalf("skipped = %d with %d details (cap %d)", skipped, len(details), maxFindingSkipDetails)
		}
		if err == nil && ingested+skipped > bytes.Count(data, []byte{'\n'})+1 {
			t.Fatalf("%d records from %d lines", ingested+skipped, bytes.Count(data, []byte{'\n'})+1)
		}
	})
}
