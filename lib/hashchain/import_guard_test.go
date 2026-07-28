package hashchain

// Enforces the hard cross-repo invariant from
// CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.0: the hashchain
// package must import ONLY the Go standard library. PoC 2 (Data Harbor) vendors
// this package verbatim into a separate repository, so any platform-internal or
// third-party import here would break that reuse. This test fails the build the
// moment a non-stdlib import is added, rather than relying on review vigilance.

import (
	"go/build"
	"strings"
	"testing"
)

func TestPackageImportsStdlibOnly(t *testing.T) {
	// "." is the package directory when `go test` runs. Mode 0 collects the
	// non-test (production) imports, which are exactly what PoC 2 would vendor.
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatalf("import dir: %v", err)
	}

	if len(pkg.Imports) == 0 {
		t.Fatal("expected hashchain to have production imports; found none (wrong dir?)")
	}

	for _, imp := range pkg.Imports {
		if isNonStdlibImport(imp) {
			t.Errorf("non-stdlib import not allowed in hashchain package: %q "+
				"(the package must stay stdlib-only for cross-repo reuse)", imp)
		}
	}
}

// isNonStdlibImport reports whether an import path refers to a package outside
// the Go standard library. Standard-library import paths never contain a dot in
// their first path segment; external modules always begin with a domain
// (e.g. "github.com/...", "golang.org/x/..."), and relative imports begin with
// "." — both are rejected.
func isNonStdlibImport(importPath string) bool {
	if strings.HasPrefix(importPath, ".") {
		return true
	}
	first, _, _ := strings.Cut(importPath, "/")
	return strings.Contains(first, ".")
}
