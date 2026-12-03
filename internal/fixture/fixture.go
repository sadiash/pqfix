// Package fixture loads the broken and fixed samples under testdata/ and
// checks that each pair is a valid test case.
package fixture

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Dir returns testdata/<kind> at the repo root.
func Dir(kind string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", kind)
}

// Pair is one sample file before and after the fix.
type Pair struct {
	Name          string
	Broken, Fixed string
}

// Load returns every file in testdata/<kind>/broken with its counterpart in
// testdata/<kind>/fixed. It fails the test if either side is missing.
func Load(t testing.TB, kind string) []Pair {
	t.Helper()
	brokenDir := filepath.Join(Dir(kind), "broken")
	fixedDir := filepath.Join(Dir(kind), "fixed")

	entries, err := os.ReadDir(brokenDir)
	if err != nil {
		t.Fatalf("read %s: %v", brokenDir, err)
	}
	fixedEntries, err := os.ReadDir(fixedDir)
	if err != nil {
		t.Fatalf("read %s: %v", fixedDir, err)
	}
	if len(entries) != len(fixedEntries) {
		t.Fatalf("%s: %d broken files but %d fixed files", kind, len(entries), len(fixedEntries))
	}

	var pairs []Pair
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(brokenDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.ReadFile(filepath.Join(fixedDir, e.Name()))
		if err != nil {
			t.Fatalf("%s/%s has no fixed counterpart: %v", kind, e.Name(), err)
		}
		pairs = append(pairs, Pair{Name: e.Name(), Broken: string(b), Fixed: string(f)})
	}
	if len(pairs) == 0 {
		t.Fatalf("%s: no samples", kind)
	}
	return pairs
}

// Check loads the samples for kind and checks three rules:
// the broken files never mention marker, the fixed files do,
// and each fixed file differs from its broken file by exactly one line.
func Check(t *testing.T, kind, marker string) {
	t.Helper()
	for _, p := range Load(t, kind) {
		if strings.Contains(p.Broken, marker) {
			t.Errorf("%s/broken/%s already contains %q", kind, p.Name, marker)
		}
		if !strings.Contains(p.Fixed, marker) {
			t.Errorf("%s/fixed/%s does not contain %q", kind, p.Name, marker)
		}
		if n := changedLines(p.Broken, p.Fixed); n != 1 {
			t.Errorf("%s/%s: fix changes %d lines, want 1", kind, p.Name, n)
		}
	}
}

// changedLines counts lines that differ between a and b. Files with a
// different number of lines count every line, since a fix must not add or
// remove lines.
func changedLines(a, b string) int {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	if len(al) != len(bl) {
		return max(len(al), len(bl))
	}
	n := 0
	for i := range al {
		if al[i] != bl[i] {
			n++
		}
	}
	return n
}
