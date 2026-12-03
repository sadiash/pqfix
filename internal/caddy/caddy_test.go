package caddy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/fixture"
	"github.com/sadiash/pqfix/internal/repo"
)

func TestFixtures(t *testing.T) {
	fixture.Check(t, "caddy", PQGroup)
	fixture.CheckScan(t, "caddy", Scan)
}

// scan writes files into a temporary repo and scans it.
func scan(t *testing.T, files map[string]string) []finding.Finding {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := repo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := Scan(r)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// want is the part of a finding a test case checks. An empty new means the
// finding has no fix.
type want struct {
	file    string
	line    int
	status  finding.Status
	current string
	new     string
}

func TestScan(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{
			name:  "site block",
			files: map[string]string{"Caddyfile": "example.com {\n\ttls {\n\t\tcurves x25519 secp256r1\n\t}\n}\n"},
			want:  []want{{"Caddyfile", 3, finding.Fixable, "x25519 secp256r1", "\t\tcurves x25519mlkem768 x25519 secp256r1"}},
		},
		{
			name: "already post-quantum, any case",
			files: map[string]string{"Caddyfile": "a.com {\n  tls {\n    curves x25519mlkem768 x25519\n  }\n}\n" +
				"b.com {\n  tls {\n    curves X25519MLKEM768\n  }\n}\n"},
		},
		{
			name:  "upper-case classical names are still fixed",
			files: map[string]string{"Caddyfile": "a.com {\n  tls {\n    curves X25519\n  }\n}\n"},
			want:  []want{{"Caddyfile", 3, finding.Fixable, "X25519", "    curves x25519mlkem768 X25519"}},
		},
		{
			name: "placeholders are unresolved",
			files: map[string]string{"Caddyfile": "a.com {\n  tls {\n    curves {$TLS_CURVES}\n  }\n}\n" +
				"b.com {\n  tls {\n    curves {env.CURVES} x25519\n  }\n}\n" +
				"c.com {\n  tls {\n    curves {{ caddy_curves }}\n  }\n}\n"},
			want: []want{
				{"Caddyfile", 3, finding.Unresolved, "{$TLS_CURVES}", ""},
				{"Caddyfile", 8, finding.Unresolved, "{env.CURVES} x25519", ""},
				{"Caddyfile", 13, finding.Unresolved, "{{ caddy_curves }}", ""},
			},
		},
		{
			name: "comments",
			files: map[string]string{"Caddyfile": "# curves x25519\n" +
				"a.com {\n" +
				"  tls { # keep curves short\n" +
				"    # curves secp256r1\n" +
				"    #curves secp256r1\n" +
				"    curves x25519   secp384r1  # ops ticket 12\n" +
				"  }\n}\n"},
			want: []want{{"Caddyfile", 6, finding.Fixable, "x25519   secp384r1", "    curves x25519mlkem768 x25519   secp384r1  # ops ticket 12"}},
		},
		{
			name:  "CRLF line endings",
			files: map[string]string{"Caddyfile": "a.com {\r\n\ttls {\r\n\t\tcurves secp256r1\r\n\t}\r\n}\r\n"},
			want:  []want{{"Caddyfile", 3, finding.Fixable, "secp256r1", "\t\tcurves x25519mlkem768 secp256r1"}},
		},
		{
			name: "curves outside a tls block",
			files: map[string]string{"Caddyfile": "curves x25519\n" +
				"a.com {\n  curves x25519\n  tls {\n  }\n  curves x25519\n" +
				"  reverse_proxy app:443 {\n    transport http {\n      curves x25519\n    }\n  }\n}\n"},
		},
		{
			name: "nested blocks and tls with arguments",
			files: map[string]string{"Caddyfile": "{\n  email ops@example.com\n}\n" +
				"{$DOMAIN:example.com} {\n" +
				"  handle /api/* {\n" +
				"    reverse_proxy app:8080\n" +
				"  }\n" +
				"  tls ops@example.com {\n" +
				"    protocols tls1.2 tls1.3\n" +
				"    issuer acme {\n" +
				"      dir https://acme.example/dir\n" +
				"    }\n" +
				"    curves secp384r1\n" +
				"  }\n" +
				"}\n"},
			want: []want{{"Caddyfile", 13, finding.Fixable, "secp384r1", "    curves x25519mlkem768 secp384r1"}},
		},
		{
			name: "snippet blocks",
			files: map[string]string{"Caddyfile": "(strict_tls) {\n" +
				"\ttls {\n" +
				"\t\tcurves x25519 secp256r1\n" +
				"\t}\n" +
				"}\n" +
				"(tls_args) {\n" +
				"\ttls {\n" +
				"\t\tcurves {args[0]}\n" +
				"\t}\n" +
				"}\n" +
				"a.com {\n\timport strict_tls\n}\n"},
			want: []want{
				{"Caddyfile", 3, finding.Fixable, "x25519 secp256r1", "\t\tcurves x25519mlkem768 x25519 secp256r1"},
				{"Caddyfile", 8, finding.Unresolved, "{args[0]}", ""},
			},
		},
		{
			name:  "heredoc text is not read",
			files: map[string]string{"Caddyfile": "a.com {\n  tls {\n    respond <<EOF\n    }\n    curves x25519\n    EOF\n    curves secp256r1\n  }\n}\n"},
			want:  []want{{"Caddyfile", 7, finding.Fixable, "secp256r1", "    curves x25519mlkem768 secp256r1"}},
		},
		{
			name: "file patterns",
			files: map[string]string{
				"deploy/Caddyfile.prod":  "a.com {\n  tls {\n    curves x25519\n  }\n}\n",
				"sites/api.Caddyfile":    "a.com {\n  tls {\n    curves x25519\n  }\n}\n",
				"caddy/sites/blog.caddy": "a.com {\n  tls {\n    curves x25519\n  }\n}\n",
				"other/blog.caddy":       "a.com {\n  tls {\n    curves x25519\n  }\n}\n",
				"Caddyfile.json":         "a.com {\n  tls {\n    curves x25519\n  }\n}\n",
				"notes.txt":              "a.com {\n  tls {\n    curves x25519\n  }\n}\n",
			},
			want: []want{
				{"caddy/sites/blog.caddy", 3, finding.Fixable, "x25519", "    curves x25519mlkem768 x25519"},
				{"deploy/Caddyfile.prod", 3, finding.Fixable, "x25519", "    curves x25519mlkem768 x25519"},
				{"sites/api.Caddyfile", 3, finding.Fixable, "x25519", "    curves x25519mlkem768 x25519"},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scan(t, tc.files)
			if len(got) != len(tc.want) {
				for _, f := range got {
					t.Logf("got %s:%d %s %q", f.File, f.Line, f.Status, f.Current)
				}
				t.Fatalf("got %d findings, want %d", len(got), len(tc.want))
			}
			for i, w := range tc.want {
				checkFinding(t, got[i], w, tc.files[w.file])
			}
		})
	}
}

func checkFinding(t *testing.T, f finding.Finding, w want, src string) {
	t.Helper()
	if f.File != w.file || f.Line != w.line {
		t.Errorf("finding at %s:%d, want %s:%d", f.File, f.Line, w.file, w.line)
	}
	if f.Rule != finding.RuleCaddyCurves {
		t.Errorf("rule %q", f.Rule)
	}
	if f.Status != w.status {
		t.Errorf("%s:%d: status %s, want %s", f.File, f.Line, f.Status, w.status)
	}
	if f.Current != w.current {
		t.Errorf("%s:%d: current %q, want %q", f.File, f.Line, f.Current, w.current)
	}
	if f.Reason == "" || !strings.HasSuffix(f.Reason, ".") {
		t.Errorf("%s:%d: reason %q should be a sentence", f.File, f.Line, f.Reason)
	}
	if w.new == "" {
		if f.Fix != nil || f.Proposed != "" {
			t.Errorf("%s:%d: unexpected fix %+v proposed %q", f.File, f.Line, f.Fix, f.Proposed)
		}
		return
	}
	if f.Fix == nil {
		t.Fatalf("%s:%d: no fix", f.File, f.Line)
	}
	if want := PQGroup + " " + w.current; f.Proposed != want {
		t.Errorf("%s:%d: proposed %q, want %q", f.File, f.Line, f.Proposed, want)
	}
	if f.Requires != "Caddy 2.10 or later" {
		t.Errorf("%s:%d: requires %q", f.File, f.Line, f.Requires)
	}
	old := strings.TrimSuffix(strings.Split(src, "\n")[w.line-1], "\r")
	if f.Fix.Old != old {
		t.Errorf("%s:%d: fix old %q, want %q", f.File, f.Line, f.Fix.Old, old)
	}
	if f.Fix.New != w.new {
		t.Errorf("%s:%d: fix new %q, want %q", f.File, f.Line, f.Fix.New, w.new)
	}
}

func TestProtocols(t *testing.T) {
	site := func(body string) string { return "a.com {\n\ttls {\n" + body + "\t}\n}\n" }
	tests := []struct {
		name     string
		src      string
		line     int // 0 means no finding
		status   finding.Status
		current  string
		proposed string
		new      string
	}{
		{"max tls1.2", site("\t\tprotocols tls1.2 tls1.2\n"), 3, finding.Fixable,
			"tls1.2 tls1.2", "tls1.2 tls1.3", "\t\tprotocols tls1.2 tls1.3"},
		{"max below 1.2 with comment", site("\t\tprotocols tls1.0  tls1.1   # legacy\n"), 3, finding.Fixable,
			"tls1.0  tls1.1", "tls1.0  tls1.3", "\t\tprotocols tls1.0  tls1.3   # legacy"},
		{"upper case", site("\t\tprotocols TLS1.2 TLS1.2\n"), 3, finding.Fixable,
			"TLS1.2 TLS1.2", "TLS1.2 tls1.3", "\t\tprotocols TLS1.2 tls1.3"},
		{"CRLF", "a.com {\r\n  tls {\r\n    protocols tls1.2 tls1.2\r\n  }\r\n}\r\n", 3, finding.Fixable,
			"tls1.2 tls1.2", "tls1.2 tls1.3", "    protocols tls1.2 tls1.3"},
		{"min only", site("\t\tprotocols tls1.2\n"), 0, "", "", "", ""},
		{"already tls1.3", site("\t\tprotocols tls1.2 tls1.3\n"), 0, "", "", "", ""},
		{"min tls1.3", site("\t\tprotocols tls1.3\n"), 0, "", "", "", ""},
		{"env placeholder max", site("\t\tprotocols tls1.2 {$TLS_MAX}\n"), 3, finding.Unresolved,
			"tls1.2 {$TLS_MAX}", "", ""},
		{"placeholder alone", site("\t\tprotocols {env.TLS_PROTOCOLS}\n"), 3, finding.Unresolved,
			"{env.TLS_PROTOCOLS}", "", ""},
		{"placeholder min, written max", site("\t\tprotocols {$TLS_MIN} tls1.3\n"), 0, "", "", "", ""},
		{"commented out", site("\t\t# protocols tls1.2 tls1.2\n"), 0, "", "", "", ""},
		{"outside a tls block", "a.com {\n  protocols tls1.2 tls1.2\n  reverse_proxy app {\n    transport http {\n      tls_protocols tls1.2\n    }\n  }\n}\n",
			0, "", "", "", ""},
		{"snippet", "(t) {\n  tls {\n    protocols tls1.2 tls1.2\n  }\n}\n", 3, finding.Fixable,
			"tls1.2 tls1.2", "tls1.2 tls1.3", "    protocols tls1.2 tls1.3"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []finding.Finding
			for _, f := range scan(t, map[string]string{"Caddyfile": tc.src}) {
				if f.Rule == finding.RuleCaddyProtocols {
					got = append(got, f)
				}
			}
			if tc.line == 0 {
				if len(got) != 0 {
					t.Fatalf("got %+v, want no finding", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1", len(got))
			}
			f := got[0]
			if f.Line != tc.line || f.Status != tc.status || f.Current != tc.current || f.Proposed != tc.proposed {
				t.Errorf("got line %d %s current %q proposed %q, want line %d %s current %q proposed %q",
					f.Line, f.Status, f.Current, f.Proposed, tc.line, tc.status, tc.current, tc.proposed)
			}
			if !strings.Contains(f.Reason, "TLS 1.3") || !strings.HasSuffix(f.Reason, ".") {
				t.Errorf("reason %q", f.Reason)
			}
			if tc.new == "" {
				if f.Fix != nil {
					t.Errorf("unexpected fix %+v", f.Fix)
				}
				return
			}
			old := strings.TrimSuffix(strings.Split(tc.src, "\n")[tc.line-1], "\r")
			if f.Fix == nil || f.Fix.Old != old || f.Fix.New != tc.new {
				t.Errorf("fix %+v, want old %q new %q", f.Fix, old, tc.new)
			}
			if f.Requires != "Caddy 2.10 or later" {
				t.Errorf("requires %q", f.Requires)
			}
		})
	}
}
