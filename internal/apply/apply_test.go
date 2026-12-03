package apply

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/repo"
)

func fix(file string, line int, old, new string) finding.Finding {
	return finding.Finding{File: file, Line: line, Status: finding.Fixable, Fix: &finding.Fix{Old: old, New: new}}
}

func TestLines(t *testing.T) {
	src := "a\nb\r\nc\n"
	out, n, skips := Lines(src, []finding.Finding{
		fix("f", 2, "b", "B"),                            // CRLF kept
		fix("f", 3, "x", "X"),                            // stale: skipped
		fix("f", 9, "z", "Z"),                            // past end: skipped
		fix("f", 2, "b", "again"),                        // same line twice: skipped
		{File: "f", Line: 1, Status: finding.Unresolved}, // no Fix: Apply filters these
	}[:4])
	if out != "a\nB\r\nc\n" || n != 1 || len(skips) != 3 {
		t.Errorf("out=%q n=%d skips=%v", out, n, skips)
	}
}

func TestApplyWritesFiles(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "nginx.conf")
	os.WriteFile(conf, []byte("server {\n    ssl_ecdh_curve X25519;\n}\n"), 0o640)
	os.WriteFile(filepath.Join(root, "other.conf"), []byte("x\n"), 0o644)

	r, err := repo.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Apply(r, []finding.Finding{
		fix("nginx.conf", 2, "    ssl_ecdh_curve X25519;", "    ssl_ecdh_curve X25519MLKEM768:X25519;"),
		{File: "other.conf", Line: 1, Status: finding.Unresolved},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 1 || len(res.Skips) != 0 {
		t.Fatalf("res = %+v", res)
	}
	got, _ := os.ReadFile(conf)
	if string(got) != "server {\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n" {
		t.Errorf("file = %q", got)
	}
	info, _ := os.Stat(conf)
	if info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 2 {
		t.Errorf("temp file left behind: %v", entries)
	}
}

func TestDiffShape(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\n"
	b := strings.Replace(strings.Replace(a, "\n2\n", "\nTWO\n", 1), "\n18\n", "\nEIGHTEEN\n", 1)
	got := Diff("f.txt", a, b)
	want := `--- a/f.txt
+++ b/f.txt
@@ -1,5 +1,5 @@
 1
-2
+TWO
 3
 4
 5
@@ -15,6 +15,6 @@
 15
 16
 17
-18
+EIGHTEEN
 19
 20
`
	if got != want {
		t.Errorf("Diff:\n%s\nwant:\n%s", got, want)
	}
	if Diff("f", a, a) != "" {
		t.Error("equal inputs should give empty diff")
	}
}

// TestDiffAppliesWithGit checks that git apply accepts each diff and turns
// a into b, including files without a final newline and CRLF files.
func TestDiffAppliesWithGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	cases := map[string][2]string{
		"one line":        {"a\nb\nc\n", "a\nB\nc\n"},
		"no final EOL":    {"a\nb\nc", "a\nb\nC"},
		"context no EOL":  {"a\nb\nc", "A\nb\nc"},
		"crlf":            {"a\r\nb\r\nc\r\n", "a\r\nB\r\nc\r\n"},
		"near hunks":      {"1\n2\n3\n4\n5\n6\n7\n8\n9\n", "1\nX\n3\n4\n5\n6\n7\nY\n9\n"},
		"single line":     {"only\n", "changed\n"},
		"adjacent":        {"a\nb\nc\nd\n", "a\nB\nC\nd\n"},
		"adjacent at end": {"a\nb\nc", "a\nB\nC"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "f.conf")
			os.WriteFile(p, []byte(c[0]), 0o644)
			patch := filepath.Join(dir, "p.diff")
			os.WriteFile(patch, []byte(Diff("f.conf", c[0], c[1])), 0o644)
			cmd := exec.Command("git", "apply", "--unsafe-paths", "--directory=", "-p1", patch)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git apply: %v\n%s\npatch:\n%s", err, out, Diff("f.conf", c[0], c[1]))
			}
			got, _ := os.ReadFile(p)
			if string(got) != c[1] {
				t.Errorf("after git apply: %q, want %q", got, c[1])
			}
		})
	}
}

func TestDirty(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	if _, err := Dirty(dir); err != ErrNotGit {
		t.Fatalf("plain dir: err = %v, want ErrNotGit", err)
	}
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	os.WriteFile(filepath.Join(dir, "a.conf"), []byte("x\n"), 0o644)
	if d, err := Dirty(dir); err != nil || len(d) != 1 || d[0] != "a.conf" {
		t.Fatalf("untracked: dirty = %v, err = %v", d, err)
	}
	git("add", ".")
	git("commit", "-q", "-m", "x")
	if d, err := Dirty(dir); err != nil || len(d) != 0 {
		t.Fatalf("clean: dirty = %v, err = %v", d, err)
	}
}

func TestLinesMergesFixesOnOneLine(t *testing.T) {
	old := "    ssl_protocols TLSv1.2; ssl_ecdh_curve X25519;"
	src := "server {\n" + old + "\r\n}\n"
	out, n, skips := Lines(src, []finding.Finding{
		fix("f", 2, old, "    ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519;"),
		fix("f", 2, old, "    ssl_protocols TLSv1.2; ssl_ecdh_curve X25519MLKEM768:X25519;"),
	})
	want := "server {\n    ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519;\r\n}\n"
	if out != want || n != 1 || len(skips) != 0 {
		t.Errorf("out=%q n=%d skips=%v", out, n, skips)
	}
}

func TestLineEdit(t *testing.T) {
	for _, c := range []struct{ old, new string }{
		{"curves X25519:P-256", "curves X25519MLKEM768:X25519:P-256"},
		{"a b", "a c b"},
		{"abc", "abc"},
		{"", "x"},
		{"aaa", "aaaa"},
	} {
		e := lineEdit(c.old, c.new)
		if got := c.old[:e.start] + e.text + c.old[e.end:]; got != c.new {
			t.Errorf("lineEdit(%q, %q) rebuilds %q", c.old, c.new, got)
		}
	}
}

func TestDiffGroupsAdjacentLines(t *testing.T) {
	got := Diff("f", "a\nb\nc\nd\n", "a\nB\nC\nd\n")
	want := "--- a/f\n+++ b/f\n@@ -1,4 +1,4 @@\n a\n-b\n-c\n+B\n+C\n d\n"
	if got != want {
		t.Errorf("Diff:\n%s\nwant:\n%s", got, want)
	}
}
