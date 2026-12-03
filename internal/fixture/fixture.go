// Package fixture loads the broken and fixed samples under testdata/ and
// checks that each pair is a valid test case.
package fixture

import (
	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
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

// ScanFunc is a rule's Scan function.
type ScanFunc func(*repo.Repo) ([]finding.Finding, error)

// CheckScan runs scan over testdata/<kind>/broken and testdata/<kind>/fixed.
// The broken samples must give fixable findings whose fixes, applied line by
// line, turn each broken file into its fixed file. The fixed samples must
// give no findings.
func CheckScan(t *testing.T, kind string, scan ScanFunc) {
	t.Helper()

	fixed, err := repo.Open(filepath.Join(Dir(kind), "fixed"))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := scan(fixed)
	if err != nil {
		t.Fatalf("scan fixed: %v", err)
	}
	for _, f := range fs {
		t.Errorf("%s/fixed: unexpected finding %s:%d %s %s", kind, f.File, f.Line, f.Rule, f.Status)
	}

	broken, err := repo.Open(filepath.Join(Dir(kind), "broken"))
	if err != nil {
		t.Fatal(err)
	}
	fs, err = scan(broken)
	if err != nil {
		t.Fatalf("scan broken: %v", err)
	}
	if len(fs) == 0 {
		t.Fatalf("%s/broken: no findings", kind)
	}
	byFile := map[string][]finding.Finding{}
	for _, f := range fs {
		if f.Status != finding.Fixable || f.Fix == nil {
			t.Errorf("%s/broken: %s:%d is %s with fix %v, want fixable with a fix", kind, f.File, f.Line, f.Status, f.Fix)
			continue
		}
		byFile[f.File] = append(byFile[f.File], f)
	}
	for _, p := range Load(t, kind) {
		got := Apply(t, p.Broken, byFile[p.Name])
		if got != p.Fixed {
			t.Errorf("%s/%s: applying the fixes gives\n%s\nwant\n%s", kind, p.Name, got, p.Fixed)
		}
	}
}

// Apply replaces each finding's line with Fix.New after checking that the
// line reads Fix.Old. Line endings stay as they were.
func Apply(t testing.TB, src string, fs []finding.Finding) string {
	t.Helper()
	lines := strings.Split(src, "\n")
	for _, f := range fs {
		i := f.Line - 1
		if i < 0 || i >= len(lines) {
			t.Errorf("%s:%d: line out of range", f.File, f.Line)
			continue
		}
		cur, cr := strings.CutSuffix(lines[i], "\r")
		if cur != f.Fix.Old {
			t.Errorf("%s:%d: line reads %q, fix expects %q", f.File, f.Line, cur, f.Fix.Old)
			continue
		}
		lines[i] = f.Fix.New
		if cr {
			lines[i] += "\r"
		}
	}
	return strings.Join(lines, "\n")
}
