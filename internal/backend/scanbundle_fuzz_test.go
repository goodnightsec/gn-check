package backend

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/goodnightsec/gn-check/internal/types"
)

// FuzzDecodeScanBundleUpload feeds arbitrary request bodies to the scan-bundle
// import decoder (POST /api/scans/import): plain JSON manifests and zip
// archives carrying manifest.json, including the central-directory pre-scan.
// It must never panic, never leave a spool file behind, and every bundle it
// returns must respect the findings cap and survive Validate without panicking.
func FuzzDecodeScanBundleUpload(f *testing.F) {
	bundle := sampleBundleForTest()
	manifest, err := json.Marshal(bundle)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(manifest)
	f.Add(fuzzScanBundleZip(f, map[string][]byte{types.ScanBundleManifestName: manifest}))
	f.Add(fuzzScanBundleZip(f, map[string][]byte{"other.json": manifest}))
	f.Add(fuzzScanBundleZip(f, map[string][]byte{types.ScanBundleManifestName: []byte(`{"findings":{}}`)}))
	f.Add(fuzzScanBundleZip(f, nil))
	for _, seed := range []string{
		`{"format":"x","format_version":1,"findings":null}`,
		`{"findings":[{},{}]} trailing`,
		`{"findings":[1]}`,
		`[]`,
		"PK\x03\x04",
		"PK\x05\x06" + string(make([]byte, 18)),
		"PK\x07\x08garbage",
		"",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, body []byte) {
		spoolDir := t.TempDir()
		s := &Server{exportSpoolDir: spoolDir}
		req := httptest.NewRequest(http.MethodPost, "/api/scans/import", bytes.NewReader(body))
		got, err := s.decodeScanBundleUpload(httptest.NewRecorder(), req)
		if entries, rerr := os.ReadDir(spoolDir); rerr != nil {
			t.Fatal(rerr)
		} else if len(entries) != 0 {
			t.Fatalf("scan bundle spool leaked %d files", len(entries))
		}
		if err != nil {
			if got != nil {
				t.Fatalf("decode returned a bundle together with error %v", err)
			}
			return
		}
		if got == nil {
			t.Fatal("decode returned neither a bundle nor an error")
		}
		if len(got.Findings) > types.ScanBundleMaxFindings {
			t.Fatalf("%d findings exceed the %d cap", len(got.Findings), types.ScanBundleMaxFindings)
		}
		_ = got.Validate()
	})
}

func fuzzScanBundleZip(tb testing.TB, files map[string][]byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			tb.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}
