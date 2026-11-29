package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/goodnightsec/gn-check/internal/types"
)

// The fuzz targets below cover the parsers for output of the tools the node
// runs (Nuclei stats on stderr, Nuclei's trace log, naabu's results file).
// That output is shaped by the scanned targets, so it is untrusted input: the
// parsers must never panic and must keep their documented invariants.

// FuzzParseNucleiStats checks the Nuclei -stats-json line parser and the
// stderr writer that frames lines for it.
func FuzzParseNucleiStats(f *testing.F) {
	for _, seed := range []string{
		`{"duration":"0:00:05","errors":"0","hosts":"1","matched":"2","percent":"40","requests":"40","rps":"8","startedAt":"2026-01-01T00:00:00Z","templates":"10","total":"100"}`,
		`{"percent":40.5,"total":100,"requests":40,"hosts":1,"rps":8,"matched":2}`,
		`{"percent":"x","total":"1e400"}`,
		`{"percent":null,"total":[]}`,
		`{"total":1}`,
		`[INF] Current nuclei version: v3`,
		`{"percent":1,"total":1`,
		"  {\"percent\":\"1\",\"total\":\"2\"}  \n",
		"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		p, ok := parseNucleiStats(line)
		if !ok {
			if p != (types.ScanProgress{}) {
				t.Fatalf("non-stats line returned progress %+v", p)
			}
		} else if trimmed := bytes.TrimSpace(line); len(trimmed) == 0 || trimmed[0] != '{' {
			t.Fatalf("non-object line %q parsed as stats", line)
		}

		// The same bytes as a stderr stream: every byte is mirrored, and the
		// partial-line buffer stays bounded.
		var raw, errOut bytes.Buffer
		w := &statsWriter{setProgress: func(types.ScanProgress) {}, errOut: &errOut, rawOut: &raw}
		n, err := w.Write(line)
		if err != nil || n != len(line) {
			t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(line))
		}
		_, _ = w.Write(line)
		if len(w.buf) > maxCapturedOutput {
			t.Fatalf("pending line buffer grew to %d bytes (cap %d)", len(w.buf), maxCapturedOutput)
		}
		w.flush()
		if !bytes.Equal(raw.Bytes(), append(append([]byte{}, line...), line...)) {
			t.Fatal("raw mirror does not match the written bytes")
		}
	})
}

// FuzzParseNaabuResults checks the naabu results-file parser. Its output
// becomes Nuclei's target list, one target per line.
func FuzzParseNaabuResults(f *testing.F) {
	for _, seed := range []string{
		`{"host":"scanme.invalid","ip":"192.0.2.1","port":443}` + "\n" + `{"ip":"192.0.2.2","port":80}`,
		`{"ip":"2001:db8::1","port":8443}`,
		`{"host":"a","port":0}`,
		`{"host":"a","port":-1}`,
		`{"host":"a","port":"80"}`,
		"192.0.2.1:22\n192.0.2.1:22\r\n\n  scanme.invalid:80  \n",
		":80\nno-port\n{broken",
		`{"host":"a\nb.invalid","port":80}` + "\n" + "c\td:80\n",
		"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "discovery.jsonl")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		targets, err := parseNaabuResults(path)
		if err != nil {
			return // only an over-long line, which is reported, not parsed
		}
		seen := make(map[string]struct{}, len(targets))
		for _, target := range targets {
			if target == "" {
				t.Fatal("empty target")
			}
			if strings.IndexFunc(target, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
				t.Fatalf("target %q holds whitespace or control characters", target)
			}
			if _, dup := seen[target]; dup {
				t.Fatalf("duplicate target %q", target)
			}
			seen[target] = struct{}{}
		}
	})
}

// FuzzCoveredEndpointsFromTrace checks the Nuclei -trace-log parser that
// decides which template/endpoint pairs a scan really reached.
func FuzzCoveredEndpointsFromTrace(f *testing.F) {
	if seed, err := os.ReadFile(filepath.Join("testdata", "nuclei-v3.11-trace.jsonl")); err == nil {
		f.Add(seed)
	} else {
		f.Fatal(err)
	}
	for _, seed := range []string{
		`{"template":"/t/a.yaml","type":"http","input":"https://scanme.invalid/","address":"192.0.2.1:443","error":"none"}`,
		`{"template":"/t/a.yaml","type":"tcp","input":"scanme.invalid:22","error":"none"}` + "\r\n",
		`{"template":"/t/../t/a.yaml","type":"http","input":"http://[2001:db8::1]/","error":"none"}`,
		`{"template":"/t/a.yaml","type":"http","address":"192.0.2.1:9","error":"port closed"}`,
		`{"template":"/t/unknown.yaml","type":"http","address":"192.0.2.1:80","error":"none"}`,
		`{"template":"/t/a.yaml","error":null}` + "\n" + `not json` + "\n",
		`{"template":"/t/a.yaml","type":"http","error":"none"}`,
		"\n\n",
		"",
	} {
		f.Add([]byte(seed))
	}
	byPath := map[string]string{
		filepath.Clean("/t/a.yaml"): "a",
		filepath.Clean("/t/b.yaml"): "b",
	}
	f.Fuzz(func(t *testing.T, trace []byte) {
		res := coveredEndpointsFromTrace(bytes.NewReader(trace), byPath)
		if len(bytes.TrimSpace(trace)) == 0 {
			if res.Endpoints == nil || len(res.Endpoints) != 0 || res.Warning != "" {
				t.Fatalf("empty trace = %+v; want non-nil empty coverage, no warning", res)
			}
			return
		}
		for i, ep := range res.Endpoints {
			if ep.TemplateID != "a" && ep.TemplateID != "b" {
				t.Fatalf("endpoint %+v names a template id outside the manifest", ep)
			}
			if ep.Endpoint == "" || ep.Endpoint != types.EndpointKey(ep.Endpoint, "") {
				t.Fatalf("endpoint %+v is not a canonical host:port key", ep)
			}
			if i > 0 {
				prev := res.Endpoints[i-1]
				if prev.TemplateID > ep.TemplateID || (prev.TemplateID == ep.TemplateID && prev.Endpoint >= ep.Endpoint) {
					t.Fatalf("endpoints not sorted and unique: %+v then %+v", prev, ep)
				}
			}
		}
		if len(res.Endpoints) > maxCoveragePairs {
			t.Fatalf("%d endpoints exceed the %d cap", len(res.Endpoints), maxCoveragePairs)
		}
	})
}
