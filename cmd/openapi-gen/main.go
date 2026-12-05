// SPDX-License-Identifier: AGPL-3.0-or-later

// Command openapi-gen writes api/openapi.json from the backend's code
// (internal/apispec). Run it from the module root after changing a route or a
// request or response type:
//
//	go run ./cmd/openapi-gen
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/goodnightsec/gn-check/internal/apispec"
)

func main() {
	out, err := apispec.Generate(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "openapi-gen:", err)
		os.Exit(1)
	}
	path := filepath.Join("api", "openapi.json")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "openapi-gen:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", path)
}
