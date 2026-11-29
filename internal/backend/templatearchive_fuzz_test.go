package backend

import (
	"testing"

	"github.com/goodnightsec/gn-check/internal/store"
)

// FuzzParsePortableArchive feeds arbitrary uploads to the portable template
// import parser (gzipped tar or JSON). It must never panic, and an accepted
// archive holds only entries that passed validation.
func FuzzParsePortableArchive(f *testing.F) {
	template := portableTestTemplate("portable-check", "custom", "custom/portable-check.yaml")
	set := &portableSet{Name: "Portable set", TemplateIDs: []string{template.ID}}
	tarGz, err := buildPortableTarGz([]store.Template{template}, set)
	if err != nil {
		f.Fatal(err)
	}
	jsonDoc, err := buildPortableJSON([]store.Template{template}, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(tarGz, "templates.tar.gz")
	f.Add(jsonDoc, "templates.json")
	f.Add(tarGz[:len(tarGz)/2], "templates.tgz")
	f.Add([]byte(`{"version":1,"templates":[]}`), "x.json")
	f.Add([]byte(`{"version":2}`), "x.json")
	f.Add([]byte(`{"version":1,"unknown":true}`), "x.json")
	f.Add([]byte("not gzip"), "x.gz")
	f.Add([]byte{}, "")

	f.Fuzz(func(t *testing.T, data []byte, filename string) {
		parsed, err := parsePortableArchive(data, filename)
		if err != nil {
			return
		}
		if len(parsed.Templates) > maxPortableFiles {
			t.Fatalf("%d templates exceed the %d cap", len(parsed.Templates), maxPortableFiles)
		}
	})
}
