package scanner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goodnightsec/gn-check/internal/types"
)

// FuzzBundleApply feeds arbitrary bytes to the template-bundle push path
// (gunzip, untar, manifest parse, per-file hash check, activation). The body
// comes from the network, so it must never panic, never write outside the
// store's directory, and either activate a bundle that verifies or leave the
// node with no active bundle and no staging leftovers.
func FuzzBundleApply(f *testing.F) {
	valid := []bundleFile{
		{name: "http/a.yaml", content: "id: a\n"},
		{name: "dns/b.yaml", content: "id: b\n"},
	}
	f.Add(makeBundle(f, valid, nil, nil))
	f.Add(makeBundle(f, []bundleFile{{name: "c.yaml", content: ""}}, nil, nil))
	f.Add(makeBundle(f, valid, &types.TemplateBundleManifest{Digest: "wrong", Templates: []types.TemplateBundleEntry{
		{ID: "a", Path: "http/a.yaml", SHA256: "00"},
	}}, nil))
	f.Add(makeBundle(f, valid, nil, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	}))
	f.Add(makeBundle(f, []bundleFile{{name: "../escape.yaml", content: "x"}}, nil, nil))
	f.Add(makeBundle(f, []bundleFile{{name: "/abs.yaml", content: "x"}}, nil, nil))
	f.Add(makeBundle(f, []bundleFile{{name: "d.yaml", content: "1"}, {name: "./d.yaml", content: "2"}}, nil, nil))
	f.Add(fuzzGzip(f, []byte("not a tar archive")))
	f.Add(fuzzGzip(f, nil))
	f.Add([]byte{})
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00})
	f.Add([]byte("{}"))

	f.Fuzz(func(t *testing.T, body []byte) {
		parent := t.TempDir()
		root := filepath.Join(parent, "_bundle")
		b, err := newBundleStore(root)
		if err != nil {
			t.Fatal(err)
		}
		status, err := b.apply(bytes.NewReader(body))

		// Nothing may appear next to the store directory (path escape).
		entries, rerr := os.ReadDir(parent)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if len(entries) != 1 || entries[0].Name() != "_bundle" {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("bundle wrote outside its store: %v", names)
		}
		// Staging directories never outlive apply.
		stores, rerr := os.ReadDir(root)
		if rerr != nil {
			t.Fatal(rerr)
		}
		for _, e := range stores {
			if strings.HasPrefix(e.Name(), "staging-") {
				t.Fatalf("staging dir %q left behind (apply err: %v)", e.Name(), err)
			}
		}

		if err != nil {
			if got := b.activeDigest(); got != "" {
				t.Fatalf("failed apply changed the active digest to %q: %v", got, err)
			}
			if _, serr := os.Stat(b.activePath()); !os.IsNotExist(serr) {
				t.Fatalf("failed apply left an active tree (stat: %v): %v", serr, err)
			}
			return
		}

		// A bundle that activated must re-verify from disk.
		if status.TemplateCount == 0 {
			t.Fatal("activated a bundle with no templates")
		}
		if status.TemplatesCommit != b.activeDigest() {
			t.Fatalf("status digest %q != active digest %q", status.TemplatesCommit, b.activeDigest())
		}
		manifest, err := readManifest(b.activePath())
		if err != nil {
			t.Fatalf("active manifest unreadable: %v", err)
		}
		if err := verifyManifest(b.activePath(), manifest); err != nil {
			t.Fatalf("active bundle no longer verifies: %v", err)
		}
		ids := make([]string, 0, len(manifest.Templates))
		for _, e := range manifest.Templates {
			ids = append(ids, e.ID)
		}
		templates, unlock, err := b.lockTemplates(ids, status.TemplatesCommit)
		if err != nil {
			t.Fatalf("lockTemplates on the active bundle: %v", err)
		}
		defer unlock()
		active := b.activePath() + string(os.PathSeparator)
		for _, tpl := range templates {
			if !strings.HasPrefix(tpl.Path, active) {
				t.Fatalf("template %q resolves outside the active tree: %q", tpl.ID, tpl.Path)
			}
		}
	})
}

func fuzzGzip(tb testing.TB, data []byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		tb.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}
