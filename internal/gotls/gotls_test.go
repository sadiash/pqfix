package gotls

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/fixture"
	"github.com/sadiash/pqfix/internal/repo"
)

func TestFixtures(t *testing.T) {
	fixture.Check(t, "gotls", PQCurve)
	fixture.CheckScan(t, "gotls", Scan)
}

// want is one expected finding. New is checked only for fixable findings.
type want struct {
	file   string
	line   int
	rule   string
	status finding.Status
	cur    string
	new    string
}

func TestScan(t *testing.T) {
	const cp = finding.RuleGoCurvePreferences
	const gv = finding.RuleGoVersion
	const mv = finding.RuleGoMaxVersion
	tlsMain := "package main\n\nimport \"crypto/tls\"\n\nvar _ = tls.Config{}\n"
	plainMain := "package main\n\nfunc main() {}\n"

	tests := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{
			name: "pointer literal",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
`},
			want: []want{{"main.go", 5, cp, finding.Fixable, "tls.X25519, tls.CurveP256",
				"var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}"}},
		},
		{
			name: "value literal with comment",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = tls.Config{
	MinVersion:       tls.VersionTLS12,
	CurvePreferences: []tls.CurveID{tls.CurveP384}, // FIPS
}
`},
			want: []want{{"main.go", 7, cp, finding.Fixable, "tls.CurveP384",
				"\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}, // FIPS"}},
		},
		{
			name: "renamed import",
			files: map[string]string{"main.go": `package main

import ctls "crypto/tls"

var c = &ctls.Config{CurvePreferences: []ctls.CurveID{ctls.X25519}}
`},
			want: []want{{"main.go", 5, cp, finding.Fixable, "ctls.X25519",
				"var c = &ctls.Config{CurvePreferences: []ctls.CurveID{ctls.X25519MLKEM768, ctls.X25519}}"}},
		},
		{
			name: "dot import",
			files: map[string]string{"main.go": `package main

import . "crypto/tls"

var c = &Config{CurvePreferences: []CurveID{X25519}}
`},
			want: []want{{"main.go", 5, cp, finding.Fixable, "X25519",
				"var c = &Config{CurvePreferences: []CurveID{X25519MLKEM768, X25519}}"}},
		},
		{
			name: "assignment",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

func f(c *tls.Config) {
	c.CurvePreferences = []tls.CurveID{tls.CurveP256, 29}
}
`},
			want: []want{{"main.go", 6, cp, finding.Fixable, "tls.CurveP256, 29",
				"\tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256, 29}"}},
		},
		{
			name: "multi-line literal",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{
	CurvePreferences: []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
	},
}
`},
			want: []want{{"main.go", 7, cp, finding.Fixable, "tls.X25519, tls.CurveP256",
				"\t\ttls.X25519MLKEM768, tls.X25519,"}},
		},
		{
			name: "CRLF",
			files: map[string]string{"main.go": "package main\r\n\r\nimport \"crypto/tls\"\r\n\r\n" +
				"var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\r\n"},
			want: []want{{"main.go", 5, cp, finding.Fixable, "tls.X25519",
				"var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}"}},
		},
		{
			name: "empty literal means defaults",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{CurvePreferences: []tls.CurveID{}}
`},
		},
		{
			name: "nil means defaults",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{CurvePreferences: nil}

func f(d *tls.Config) { d.CurvePreferences = nil }
`},
		},
		{
			name: "variable",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var curves = []tls.CurveID{tls.X25519}
var c = &tls.Config{CurvePreferences: curves}
`},
			want: []want{{"main.go", 6, cp, finding.Unresolved, "curves", ""}},
		},
		{
			name: "element is a variable",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var extra tls.CurveID
var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, extra}}
`},
			want: []want{{"main.go", 6, cp, finding.Unresolved, "[]tls.CurveID{tls.X25519, extra}", ""}},
		},
		{
			name: "append",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

func f(c *tls.Config) {
	c.CurvePreferences = append(c.CurvePreferences,
		tls.CurveP521)
}
`},
			want: []want{{"main.go", 6, cp, finding.Unresolved, "append(c.CurvePreferences, tls.CurveP521)", ""}},
		},
		{
			name: "already has X25519MLKEM768",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
var d = &tls.Config{CurvePreferences: []tls.CurveID{4588}}
`},
		},
		{
			name: "SecP256r1MLKEM768 only",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256}}
`},
		},
		{
			name: "assignment of another type is ignored",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

type opts struct{ CurvePreferences []string }

var _ tls.CurveID

func f(o *opts) { o.CurvePreferences = []string{"x25519"} }
`},
		},
		{
			name:  "unparseable file",
			files: map[string]string{"main.go": "package main\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}\n"},
		},
		{
			name: "no crypto/tls import",
			files: map[string]string{"main.go": `package main

import tls "example.com/mytls"

var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
`},
		},
		{
			name: "go.mod 1.21 with TLS code",
			files: map[string]string{
				"go.mod":  "module example.com/a\n\ngo 1.21\n\ntoolchain go1.25.0\n",
				"main.go": tlsMain,
			},
			want: []want{{"go.mod", 3, gv, finding.NeedsUpgrade, "1.21", ""}},
		},
		{
			name: "go.mod 1.22.3 with net/http only",
			files: map[string]string{
				"go.mod":     "module example.com/a\r\n\r\ngo 1.22.3\r\n",
				"cmd/srv.go": "package main\n\nimport _ \"net/http\"\n",
			},
			want: []want{{"go.mod", 3, gv, finding.NeedsUpgrade, "1.22.3", ""}},
		},
		{
			name: "go.mod 1.21 without TLS code",
			files: map[string]string{
				"go.mod":  "module example.com/a\n\ngo 1.21\n",
				"main.go": plainMain,
			},
		},
		{
			name: "go.mod 1.24.0",
			files: map[string]string{
				"go.mod":  "module example.com/a\n\ngo 1.24.0\n",
				"main.go": tlsMain,
			},
		},
		{
			name: "go.mod 1.24rc1",
			files: map[string]string{
				"go.mod":  "module example.com/a\n\ngo 1.24rc1\n",
				"main.go": tlsMain,
			},
		},
		{
			name: "nested modules",
			files: map[string]string{
				"go.mod":            "module example.com/a\n\ngo 1.20\n",
				"main.go":           plainMain,
				"svc/go.mod":        "module example.com/svc\n\ngo 1.23\n",
				"svc/main.go":       tlsMain,
				"tools/go.mod":      "module example.com/tools\n\ngo 1.19\n",
				"tools/gen/main.go": plainMain,
			},
			want: []want{{"svc/go.mod", 3, gv, finding.NeedsUpgrade, "1.23", ""}},
		},
		{
			name: "go:debug tlsmlkem=0",
			files: map[string]string{"main.go": `//go:debug tlsmlkem=0

package main

func main() {}
`},
			want: []want{{"main.go", 1, cp, finding.Unresolved, "//go:debug tlsmlkem=0", ""}},
		},
		{
			name: "go:debug other settings",
			files: map[string]string{"main.go": `//go:debug tlsmlkem=1
//go:debug default=go1.24
//go:debug panicnil=1

package main

func main() {}
`},
		},
		{
			name: "godebug in go.mod",
			files: map[string]string{
				"go.mod": "module example.com/a\n\ngo 1.25\n\ngodebug tlsmlkem=0\n\ngodebug (\n\tpanicnil=1\n\tdefault=go1.21 // old\n)\n",
			},
			want: []want{
				{"go.mod", 5, cp, finding.Unresolved, "godebug tlsmlkem=0", ""},
				{"go.mod", 9, cp, finding.Unresolved, "default=go1.21 // old", ""},
			},
		},
		{
			name: "MaxVersion VersionTLS12",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{
	MinVersion: tls.VersionTLS10,
	MaxVersion: tls.VersionTLS12, // old clients
}
`},
			want: []want{{"main.go", 7, mv, finding.Fixable, "tls.VersionTLS12",
				"\tMaxVersion: tls.VersionTLS13, // old clients"}},
		},
		{
			name: "MaxVersion VersionTLS11",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{
	MinVersion: tls.VersionTLS10,
	MaxVersion: tls.VersionTLS11, // old clients
}
`},
			want: []want{{"main.go", 7, mv, finding.Fixable, "tls.VersionTLS11",
				"\tMaxVersion: tls.VersionTLS13, // old clients"}},
		},
		{
			name: "MaxVersion VersionTLS10",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{
	MinVersion: tls.VersionTLS10,
	MaxVersion: tls.VersionTLS10, // old clients
}
`},
			want: []want{{"main.go", 7, mv, finding.Fixable, "tls.VersionTLS10",
				"\tMaxVersion: tls.VersionTLS13, // old clients"}},
		},
		{
			name: "MaxVersion VersionSSL30",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = &tls.Config{
	MinVersion: tls.VersionTLS10,
	MaxVersion: tls.VersionSSL30, // old clients
}
`},
			want: []want{{"main.go", 7, mv, finding.Fixable, "tls.VersionSSL30",
				"\tMaxVersion: tls.VersionTLS13, // old clients"}},
		},
		{
			name: "MaxVersion numeric literal",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var c = tls.Config{MaxVersion: 0x0303}
`},
			want: []want{{"main.go", 5, mv, finding.Fixable, "0x0303",
				"var c = tls.Config{MaxVersion: tls.VersionTLS13}"}},
		},
		{
			name: "MaxVersion renamed import, min TLS 1.3",
			files: map[string]string{"main.go": `package main

import ctls "crypto/tls"

var c = &ctls.Config{MinVersion: ctls.VersionTLS13, MaxVersion: ctls.VersionTLS12}
`},
			want: []want{{"main.go", 5, mv, finding.Fixable, "ctls.VersionTLS12",
				"var c = &ctls.Config{MinVersion: ctls.VersionTLS13, MaxVersion: ctls.VersionTLS13}"}},
		},
		{
			name: "MaxVersion dot import numeric",
			files: map[string]string{"main.go": `package main

import . "crypto/tls"

var c = &Config{MaxVersion: 771}
`},
			want: []want{{"main.go", 5, mv, finding.Fixable, "771",
				"var c = &Config{MaxVersion: VersionTLS13}"}},
		},
		{
			name: "MaxVersion assignment",
			files: map[string]string{"main.go": "package main\r\n\r\nimport \"crypto/tls\"\r\n\r\n" +
				"func f(c *tls.Config) {\r\n\tc.MaxVersion = tls.VersionTLS12\r\n}\r\n"},
			want: []want{{"main.go", 6, mv, finding.Fixable, "tls.VersionTLS12",
				"\tc.MaxVersion = tls.VersionTLS13"}},
		},
		{
			name: "MaxVersion variable",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var maxV uint16 = tls.VersionTLS12
var c = &tls.Config{MaxVersion: maxV}

func f(c *tls.Config) { c.MaxVersion = maxV }
`},
			want: []want{
				{"main.go", 6, mv, finding.Unresolved, "maxV", ""},
				{"main.go", 8, mv, finding.Unresolved, "maxV", ""},
			},
		},
		{
			name: "MaxVersion TLS 1.3, zero or absent",
			files: map[string]string{"main.go": `package main

import "crypto/tls"

var a = &tls.Config{MaxVersion: tls.VersionTLS13}
var b = &tls.Config{MaxVersion: 0}
var c = &tls.Config{MaxVersion: 0x0304}
var d = &tls.Config{MinVersion: tls.VersionTLS12}

type opts struct{ MaxVersion string }

func f(o *opts) { o.MaxVersion = "1.2" }
`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, src := range tt.files {
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			r, err := repo.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Scan(r)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if len(got) != len(tt.want) {
				for _, f := range got {
					t.Logf("got %s:%d %s %s %q", f.File, f.Line, f.Rule, f.Status, f.Current)
				}
				t.Fatalf("got %d findings, want %d", len(got), len(tt.want))
			}
			for i, w := range tt.want {
				f := got[i]
				if f.File != w.file || f.Line != w.line || f.Rule != w.rule || f.Status != w.status || f.Current != w.cur {
					t.Errorf("finding %d = %s:%d %s %s %q, want %s:%d %s %s %q",
						i, f.File, f.Line, f.Rule, f.Status, f.Current, w.file, w.line, w.rule, w.status, w.cur)
				}
				if !strings.HasSuffix(f.Reason, ".") {
					t.Errorf("finding %d reason %q does not end with a period", i, f.Reason)
				}
				if f.Status != finding.Fixable {
					if f.Fix != nil || f.Proposed != "" {
						t.Errorf("finding %d is %s but has a fix or proposed value", i, f.Status)
					}
					continue
				}
				if f.Fix == nil {
					t.Fatalf("finding %d is fixable without a fix", i)
				}
				if f.Fix.New != w.new {
					t.Errorf("fix new = %q, want %q", f.Fix.New, w.new)
				}
				if f.Requires != requires {
					t.Errorf("requires = %q", f.Requires)
				}
				patched := fixture.Apply(t, tt.files[f.File], []finding.Finding{f})
				if _, err := parser.ParseFile(token.NewFileSet(), f.File, patched, 0); err != nil {
					t.Errorf("patched file does not parse: %v\n%s", err, patched)
				}
				if strings.Count(patched, "\r\n") != strings.Count(tt.files[f.File], "\r\n") {
					t.Errorf("patched file lost CRLF line endings")
				}
			}
		})
	}
}

func TestBelow124(t *testing.T) {
	for v, want := range map[string]bool{
		"1.21": true, "1.22.3": true, "1.23rc2": true, "1.24": false,
		"1.24.0": false, "1.24rc1": false, "1.25": false, "2.0": false,
	} {
		got, ok := below124(v)
		if !ok || got != want {
			t.Errorf("below124(%q) = %v, %v; want %v, true", v, got, ok, want)
		}
	}
	if _, ok := below124("banana"); ok {
		t.Error("below124(banana) parsed")
	}
}

func TestSkipsTestCode(t *testing.T) {
	src := "package x\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
	root := t.TempDir()
	for _, rel := range []string{"server.go", "server_test.go", "testdata/a.go", "pkg/testdata/b.go"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(src), 0o644)
	}
	r, err := repo.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := Scan(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].File != "server.go" {
		t.Errorf("findings = %+v, want one in server.go", fs)
	}
}
