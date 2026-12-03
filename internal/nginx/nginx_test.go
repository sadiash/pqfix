package nginx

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
	fixture.Check(t, "nginx", PQGroup)
	fixture.CheckScan(t, "nginx", Scan)
}

// want is the part of a finding a test case checks. An empty New means the
// finding must have no Fix.
type want struct {
	Rule    string // empty means the ssl_ecdh_curve rule
	File    string
	Line    int
	Status  finding.Status
	Current string
	Old     string
	New     string
}

// writeRepo writes files under dir. Paths use forward slashes.
func writeRepo(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func scanFiles(t *testing.T, files map[string]string) []finding.Finding {
	t.Helper()
	dir := t.TempDir()
	writeRepo(t, dir, files)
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

func checkFindings(t *testing.T, got []finding.Finding, wants []want) {
	t.Helper()
	if len(got) != len(wants) {
		for _, f := range got {
			t.Logf("got %s:%d %s %q", f.File, f.Line, f.Status, f.Current)
		}
		t.Fatalf("got %d findings, want %d", len(got), len(wants))
	}
	for i, w := range wants {
		f := got[i]
		if f.File != w.File || f.Line != w.Line || f.Status != w.Status || f.Current != w.Current {
			t.Errorf("finding %d: got %s:%d %s %q, want %s:%d %s %q",
				i, f.File, f.Line, f.Status, f.Current, w.File, w.Line, w.Status, w.Current)
		}
		rule := w.Rule
		if rule == "" {
			rule = finding.RuleNginxECDHCurve
		}
		if f.Rule != rule {
			t.Errorf("finding %d: rule %q, want %q", i, f.Rule, rule)
		}
		if !strings.HasSuffix(f.Reason, ".") {
			t.Errorf("finding %d: reason %q does not end in a period", i, f.Reason)
		}
		if w.New == "" {
			if f.Fix != nil || f.Proposed != "" || f.Requires != "" {
				t.Errorf("finding %d: want no fix, got fix %+v proposed %q requires %q", i, f.Fix, f.Proposed, f.Requires)
			}
			continue
		}
		if f.Fix == nil {
			t.Errorf("finding %d: no fix", i)
			continue
		}
		if f.Fix.Old != w.Old || f.Fix.New != w.New {
			t.Errorf("finding %d: fix\n old %q\n new %q\nwant\n old %q\n new %q", i, f.Fix.Old, f.Fix.New, w.Old, w.New)
		}
		proposed := PQGroup + ":" + f.Current
		if rule == finding.RuleNginxProtocols {
			proposed = f.Current + " TLSv1.3"
		}
		if f.Proposed != proposed {
			t.Errorf("finding %d: proposed %q", i, f.Proposed)
		}
		if f.Requires != "OpenSSL 3.5 or later" {
			t.Errorf("finding %d: requires %q", i, f.Requires)
		}
	}
}

func fixable(file string, line int, current, old, new string) want {
	return want{File: file, Line: line, Status: finding.Fixable, Current: current, Old: old, New: new}
}

func unresolved(file string, line int, current string) want {
	return want{File: file, Line: line, Status: finding.Unresolved, Current: current}
}

func protoFixable(file string, line int, current, old, new string) want {
	w := fixable(file, line, current, old, new)
	w.Rule = finding.RuleNginxProtocols
	return w
}

func protoUnresolved(file string, line int, current string) want {
	w := unresolved(file, line, current)
	w.Rule = finding.RuleNginxProtocols
	return w
}

func TestScanProtocols(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{
			name:  "TLSv1.2 only",
			files: map[string]string{"a.conf": server("    ssl_protocols TLSv1.2;")},
			want: []want{protoFixable("a.conf", 3, "TLSv1.2",
				"    ssl_protocols TLSv1.2;", "    ssl_protocols TLSv1.2 TLSv1.3;")},
		},
		{
			name:  "old versions only",
			files: map[string]string{"a.conf": server("    ssl_protocols   TLSv1 TLSv1.1 TLSv1.2 ;")},
			want: []want{protoFixable("a.conf", 3, "TLSv1 TLSv1.1 TLSv1.2",
				"    ssl_protocols   TLSv1 TLSv1.1 TLSv1.2 ;", "    ssl_protocols   TLSv1 TLSv1.1 TLSv1.2 TLSv1.3 ;")},
		},
		{
			name: "already has TLSv1.3",
			files: map[string]string{
				"a.conf": server("    ssl_protocols TLSv1.2 TLSv1.3;"),
				"b.conf": server("    ssl_protocols TLSv1 TLSv1.1 TLSv1.2 tlsv1.3;"),
				"c.conf": server("    ssl_protocols TLSv1.3;"),
			},
		},
		{
			name:  "comment after the directive",
			files: map[string]string{"a.conf": server("	ssl_protocols TLSv1.2;  # old clients")},
			want: []want{protoFixable("a.conf", 3, "TLSv1.2",
				"	ssl_protocols TLSv1.2;  # old clients", "	ssl_protocols TLSv1.2 TLSv1.3;  # old clients")},
		},
		{
			name:  "commented-out directive",
			files: map[string]string{"a.conf": server("    # ssl_protocols TLSv1.2;")},
		},
		{
			name: "variables and templates",
			files: map[string]string{
				"a.conf":          server("    ssl_protocols $protocols;"),
				"b.conf.template": server("    ssl_protocols ${SSL_PROTOCOLS};"),
				"c.conf.tmpl":     server("    ssl_protocols {{ .Values.protocols }};"),
			},
			want: []want{
				protoUnresolved("a.conf", 3, "$protocols"),
				protoUnresolved("b.conf.template", 3, "${SSL_PROTOCOLS}"),
				protoUnresolved("c.conf.tmpl", 3, "{{ .Values.protocols }}"),
			},
		},
		{
			name:  "quoted protocols",
			files: map[string]string{"a.conf": server(`    ssl_protocols "TLSv1.2" 'TLSv1.1';`)},
			want: []want{protoFixable("a.conf", 3, `"TLSv1.2" 'TLSv1.1'`,
				`    ssl_protocols "TLSv1.2" 'TLSv1.1';`, `    ssl_protocols "TLSv1.2" 'TLSv1.1' TLSv1.3;`)},
		},
		{
			name: "h5bp policy_balanced.conf",
			files: map[string]string{"h5bp/tls/policy_balanced.conf": "ssl_protocols TLSv1.2;\n" +
				"ssl_ciphers EECDH+CHACHA20:EECDH+AES;\n" +
				"ssl_ecdh_curve X25519:prime256v1:secp521r1:secp384r1;\n"},
			want: []want{
				protoFixable("h5bp/tls/policy_balanced.conf", 1, "TLSv1.2",
					"ssl_protocols TLSv1.2;", "ssl_protocols TLSv1.2 TLSv1.3;"),
				fixable("h5bp/tls/policy_balanced.conf", 3, "X25519:prime256v1:secp521r1:secp384r1",
					"ssl_ecdh_curve X25519:prime256v1:secp521r1:secp384r1;",
					"ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp521r1:secp384r1;"),
			},
		},
		{
			name: "both rules on one line, reached by include",
			files: map[string]string{
				"nginx.conf": "http { include tls-params; }\n",
				"tls-params": "ssl_protocols TLSv1.2; ssl_ecdh_curve X25519;\n",
			},
			want: []want{
				fixable("tls-params", 1, "X25519",
					"ssl_protocols TLSv1.2; ssl_ecdh_curve X25519;", "ssl_protocols TLSv1.2; ssl_ecdh_curve X25519MLKEM768:X25519;"),
				protoFixable("tls-params", 1, "TLSv1.2",
					"ssl_protocols TLSv1.2; ssl_ecdh_curve X25519;", "ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519;"),
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkFindings(t, scanFiles(t, tc.files), tc.want)
		})
	}
}

// server wraps one line in a minimal server block. The line is line 3.
func server(line string) string {
	return "server {\n    listen 443 ssl;\n" + line + "\n}\n"
}

func TestScan(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{
			name:  "auto",
			files: map[string]string{"a.conf": server("    ssl_ecdh_curve auto;"), "b.conf": server("    ssl_ecdh_curve AUTO;")},
		},
		{
			name:  "already post-quantum",
			files: map[string]string{"a.conf": server("    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;")},
		},
		{
			name:  "lower-case post-quantum group",
			files: map[string]string{"a.conf": server("    ssl_ecdh_curve x25519:x25519mlkem768;")},
		},
		{
			name: "OpenSSL default list",
			files: map[string]string{
				"a.conf": server("    ssl_ecdh_curve DEFAULT:-secp521r1;"),
				"b.conf": server("    ssl_ecdh_curve ?X25519MLKEM768:*X25519/secp384r1;"),
			},
		},
		{
			name:  "post-quantum group inside a template default",
			files: map[string]string{"a.conf.tmpl": server(`    ssl_ecdh_curve {{ .Values.curves | default "X25519MLKEM768" }};`)},
			want:  []want{unresolved("a.conf.tmpl", 3, `{{ .Values.curves | default "X25519MLKEM768" }}`)},
		},
		{
			name:  "byte order mark",
			files: map[string]string{"a.conf": "\ufeffssl_ecdh_curve X25519;\n"},
			want:  []want{fixable("a.conf", 1, "X25519", "\ufeffssl_ecdh_curve X25519;", "\ufeffssl_ecdh_curve X25519MLKEM768:X25519;")},
		},
		{
			name:  "plain list",
			files: map[string]string{"site.conf": server("    ssl_ecdh_curve X25519:prime256v1:secp384r1;")},
			want: []want{fixable("site.conf", 3, "X25519:prime256v1:secp384r1",
				"    ssl_ecdh_curve X25519:prime256v1:secp384r1;",
				"    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;")},
		},
		{
			name: "quoted values",
			files: map[string]string{
				"a.conf": server(`    ssl_ecdh_curve "X25519:prime256v1";`),
				"b.conf": server(`    ssl_ecdh_curve 'secp384r1' ;`),
			},
			want: []want{
				fixable("a.conf", 3, "X25519:prime256v1",
					`    ssl_ecdh_curve "X25519:prime256v1";`,
					`    ssl_ecdh_curve "X25519MLKEM768:X25519:prime256v1";`),
				fixable("b.conf", 3, "secp384r1",
					`    ssl_ecdh_curve 'secp384r1' ;`,
					`    ssl_ecdh_curve 'X25519MLKEM768:secp384r1' ;`),
			},
		},
		{
			name:  "nginx variable",
			files: map[string]string{"a.conf": server("    ssl_ecdh_curve $curves;")},
			want:  []want{unresolved("a.conf", 3, "$curves")},
		},
		{
			name:  "envsubst variable",
			files: map[string]string{"templates/default.conf.template": server("    ssl_ecdh_curve ${SSL_CURVES};")},
			want:  []want{unresolved("templates/default.conf.template", 3, "${SSL_CURVES}")},
		},
		{
			name:  "helm template",
			files: map[string]string{"nginx.conf.tmpl": server("    ssl_ecdh_curve {{ .Values.curves }};")},
			want:  []want{unresolved("nginx.conf.tmpl", 3, "{{ .Values.curves }}")},
		},
		{
			name: "erb and autoconf placeholders",
			files: map[string]string{
				"a.conf.erb": server("    ssl_ecdh_curve <%= @curves %>;"),
				"nginx/b.in": server("    ssl_ecdh_curve @SSL_CURVES@;"),
			},
			want: []want{
				unresolved("a.conf.erb", 3, "<%= @curves %>"),
				unresolved("nginx/b.in", 3, "@SSL_CURVES@"),
			},
		},
		{
			name:  "literal value in a template file is fixable",
			files: map[string]string{"site.conf.j2": "{% if tls %}\n    ssl_ecdh_curve X25519;\n{% endif %}\n"},
			want: []want{fixable("site.conf.j2", 2, "X25519",
				"    ssl_ecdh_curve X25519;", "    ssl_ecdh_curve X25519MLKEM768:X25519;")},
		},
		{
			name:  "comment after the directive",
			files: map[string]string{"a.conf": server("    ssl_ecdh_curve X25519:secp384r1;   # fast first")},
			want: []want{fixable("a.conf", 3, "X25519:secp384r1",
				"    ssl_ecdh_curve X25519:secp384r1;   # fast first",
				"    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;   # fast first")},
		},
		{
			name: "commented-out directive",
			files: map[string]string{
				"a.conf": server("    # ssl_ecdh_curve X25519;"),
				"b.conf": server("#ssl_ecdh_curve X25519;"),
				"c.conf": server("    ssl_protocols TLSv1.3; # ssl_ecdh_curve X25519;"),
			},
		},
		{
			name: "two directives on one line",
			files: map[string]string{
				"a.conf": server("    ssl_protocols TLSv1.3; ssl_ecdh_curve X25519;"),
				"b.conf": "server { listen 443 ssl; ssl_ecdh_curve secp384r1; }\n",
			},
			want: []want{
				fixable("a.conf", 3, "X25519",
					"    ssl_protocols TLSv1.3; ssl_ecdh_curve X25519;",
					"    ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519;"),
				fixable("b.conf", 1, "secp384r1",
					"server { listen 443 ssl; ssl_ecdh_curve secp384r1; }",
					"server { listen 443 ssl; ssl_ecdh_curve X25519MLKEM768:secp384r1; }"),
			},
		},
		{
			name:  "other directive names are not matched",
			files: map[string]string{"a.conf": server("    proxy_ssl_ecdh_curve X25519;\n    add_header X-Curve \"ssl_ecdh_curve X25519\";")},
		},
		{
			name:  "tab indentation",
			files: map[string]string{"a.conf": server("\t\tssl_ecdh_curve\tX25519:prime256v1;")},
			want: []want{fixable("a.conf", 3, "X25519:prime256v1",
				"\t\tssl_ecdh_curve\tX25519:prime256v1;",
				"\t\tssl_ecdh_curve\tX25519MLKEM768:X25519:prime256v1;")},
		},
		{
			name:  "CRLF line endings",
			files: map[string]string{"a.conf": "server {\r\n    listen 443 ssl;\r\n    ssl_ecdh_curve X25519;\r\n}\r\n"},
			want: []want{fixable("a.conf", 3, "X25519",
				"    ssl_ecdh_curve X25519;", "    ssl_ecdh_curve X25519MLKEM768:X25519;")},
		},
		{
			name: "file names that do not look like nginx config",
			files: map[string]string{
				"README.md":       server("    ssl_ecdh_curve X25519;"),
				"notes":           server("    ssl_ecdh_curve X25519;"),
				"nginx/README.md": server("    ssl_ecdh_curve X25519;"),
			},
		},
		{
			name: "config directories",
			files: map[string]string{
				"etc/nginx/sites-available/example": server("    ssl_ecdh_curve X25519;"),
				"deploy/snippets/tls":               server("    ssl_ecdh_curve X25519;"),
			},
			want: []want{
				fixable("deploy/snippets/tls", 3, "X25519", "    ssl_ecdh_curve X25519;", "    ssl_ecdh_curve X25519MLKEM768:X25519;"),
				fixable("etc/nginx/sites-available/example", 3, "X25519", "    ssl_ecdh_curve X25519;", "    ssl_ecdh_curve X25519MLKEM768:X25519;"),
			},
		},
		{
			name: "include of a file with a non-matching name",
			files: map[string]string{
				"nginx.conf": "http {\n    include tls-params;\n}\n",
				"tls-params": "ssl_ecdh_curve X25519:prime256v1;\n",
			},
			want: []want{fixable("tls-params", 1, "X25519:prime256v1",
				"ssl_ecdh_curve X25519:prime256v1;", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;")},
		},
		{
			name: "quoted include in a subdirectory",
			files: map[string]string{
				"deploy/web.conf":   "include \"params/tls\";\n",
				"deploy/params/tls": "ssl_ecdh_curve X25519;\n",
			},
			want: []want{fixable("deploy/params/tls", 1, "X25519", "ssl_ecdh_curve X25519;", "ssl_ecdh_curve X25519MLKEM768:X25519;")},
		},
		{
			name: "glob include",
			files: map[string]string{
				"nginx.conf":    "http {\n    include vhosts/*.site;\n}\n",
				"vhosts/a.site": server("    ssl_ecdh_curve X25519;"),
				"vhosts/b.site": server("    ssl_ecdh_curve secp384r1;"),
				"vhosts/c.txt":  server("    ssl_ecdh_curve secp384r1;"),
			},
			want: []want{
				fixable("vhosts/a.site", 3, "X25519", "    ssl_ecdh_curve X25519;", "    ssl_ecdh_curve X25519MLKEM768:X25519;"),
				fixable("vhosts/b.site", 3, "secp384r1", "    ssl_ecdh_curve secp384r1;", "    ssl_ecdh_curve X25519MLKEM768:secp384r1;"),
			},
		},
		{
			name: "include resolved against the nginx.conf directory",
			files: map[string]string{
				"docker/nginx.conf":       "http { include conf.d/*.conf; }\n",
				"docker/conf.d/site.conf": "server {\n    include tls/params;\n}\n",
				"docker/tls/params":       "ssl_ecdh_curve X25519;\n",
			},
			want: []want{fixable("docker/tls/params", 1, "X25519", "ssl_ecdh_curve X25519;", "ssl_ecdh_curve X25519MLKEM768:X25519;")},
		},
		{
			name: "include loop",
			files: map[string]string{
				"a.conf": "include b.inc;\nssl_ecdh_curve X25519;\ninclude a.conf;\n",
				"b.inc":  "include a.conf;\ninclude b.inc;\nssl_ecdh_curve secp384r1;\n",
			},
			want: []want{
				fixable("a.conf", 2, "X25519", "ssl_ecdh_curve X25519;", "ssl_ecdh_curve X25519MLKEM768:X25519;"),
				fixable("b.inc", 3, "secp384r1", "ssl_ecdh_curve secp384r1;", "ssl_ecdh_curve X25519MLKEM768:secp384r1;"),
			},
		},
		{
			name: "includes outside the repo are skipped",
			files: map[string]string{
				"nginx.conf": "include ../outside.inc;\ninclude /etc/nginx/tls.inc;\ninclude ../*.inc;\n",
			},
		},
		{
			name: "file found by name and by include",
			files: map[string]string{
				"nginx.conf":      "http {\n    include conf.d/*.conf;\n    include conf.d/ssl.conf;\n}\n",
				"conf.d/ssl.conf": "ssl_ecdh_curve X25519;\n",
			},
			want: []want{fixable("conf.d/ssl.conf", 1, "X25519", "ssl_ecdh_curve X25519;", "ssl_ecdh_curve X25519MLKEM768:X25519;")},
		},
		{
			name: "templated include is not followed",
			files: map[string]string{
				"nginx.conf": "include {{ .Values.tlsFile }};\ninclude ${TLS_FILE};\n",
				"tls":        "ssl_ecdh_curve X25519;\n",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkFindings(t, scanFiles(t, tc.files), tc.want)
		})
	}
}

// TestIncludeOutsideRepo puts a vulnerable file beside the repo root and
// checks that an include reaching it is not followed.
func TestIncludeOutsideRepo(t *testing.T) {
	parent := t.TempDir()
	writeRepo(t, parent, map[string]string{
		"outside.inc":     "ssl_ecdh_curve X25519;\n",
		"repo/nginx.conf": "include ../outside.inc;\ninclude ../*.inc;\ninclude " + filepath.ToSlash(filepath.Join(parent, "outside.inc")) + ";\n",
	})
	r, err := repo.Open(filepath.Join(parent, "repo"))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := Scan(r)
	if err != nil {
		t.Fatal(err)
	}
	checkFindings(t, fs, nil)
}

func TestLooksLikeConfig(t *testing.T) {
	tests := map[string]bool{
		"nginx.conf":                       true,
		"deploy/nginx.conf.default":        true,
		"site.conf":                        true,
		"site.nginx":                       true,
		"templates/default.conf.template":  true,
		"site.conf.tmpl":                   true,
		"site.conf.j2":                     true,
		"site.conf.erb":                    true,
		"site.conf.gotmpl":                 true,
		"etc/nginx/sites-enabled/default":  true,
		"conf.d/upstreams":                 true,
		"snippets/ssl-params":              true,
		"nginx/tls":                        true,
		"README.md":                        false,
		"nginx/README.md":                  false,
		"main.go":                          false,
		"haproxy.cfg":                      false,
		"config/site.yaml":                 false,
		"site.template":                    false,
		"src/conf.d.go/file.go":            false,
		"snippets.d/tls":                   false,
		"deploy/sites-available/notes.txt": false,
	}
	for p, want := range tests {
		if got := looksLikeConfig(p); got != want {
			t.Errorf("looksLikeConfig(%q) = %v, want %v", p, got, want)
		}
	}
}

// TestSafeFix checks the second fix on ssl_ecdh_curve findings: it sets the
// value to auto, which works on every OpenSSL, and nothing else changes.
func TestSafeFix(t *testing.T) {
	tests := []struct {
		name, line, want string
	}{
		{"plain", "    ssl_ecdh_curve X25519:prime256v1:secp384r1;", "    ssl_ecdh_curve auto;"},
		{"wide spacing", "    ssl_ecdh_curve      X25519:prime256v1 ;", "    ssl_ecdh_curve      auto ;"},
		{"double quotes", `    ssl_ecdh_curve "X25519:prime256v1";`, `    ssl_ecdh_curve "auto";`},
		{"single quotes", `    ssl_ecdh_curve 'secp384r1';`, `    ssl_ecdh_curve 'auto';`},
		{"comment after", "\tssl_ecdh_curve X25519:secp384r1;   # fast first", "\tssl_ecdh_curve auto;   # fast first"},
		{"two directives on one line", "    ssl_session_cache shared:SSL:10m; ssl_ecdh_curve X25519;", "    ssl_session_cache shared:SSL:10m; ssl_ecdh_curve auto;"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, eol := range []string{"\n", "\r\n"} {
				src := "server {" + eol + "    listen 443 ssl;" + eol + tc.line + eol + "}" + eol
				fs := scanFiles(t, map[string]string{"a.conf": src})
				if len(fs) != 1 || fs[0].Status != finding.Fixable {
					t.Fatalf("got %d findings, want one fixable", len(fs))
				}
				f := fs[0]
				if f.Safe == nil || f.SafeProposed != "auto" {
					t.Fatalf("safe fix %+v, safe proposed %q", f.Safe, f.SafeProposed)
				}
				// Apply reads Fix, so hand it a copy whose Fix is Safe.
				safe := f
				safe.Fix = f.Safe
				got := fixture.Apply(t, src, []finding.Finding{safe})
				want := "server {" + eol + "    listen 443 ssl;" + eol + tc.want + eol + "}" + eol
				if got != want {
					t.Errorf("applying Safe gives %q, want %q", got, want)
				}
				if f.Fix == nil || f.Fix.Old != f.Safe.Old || f.Proposed != PQGroup+":"+f.Current {
					t.Errorf("main fix changed: %+v proposed %q", f.Fix, f.Proposed)
				}
			}
		})
	}
}

// TestSafeOnlyOnFixableCurve checks that only fixable ssl_ecdh_curve
// findings carry a Safe fix, across a mixed repo and the fixture.
func TestSafeOnlyOnFixableCurve(t *testing.T) {
	fs := scanFiles(t, map[string]string{
		"a.conf": "ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\n",
		"b.conf": "ssl_protocols $protocols;\nssl_ecdh_curve $curves;\n",
		"c.conf": "ssl_protocols TLSv1.1; ssl_ecdh_curve 'prime256v1'; # x\n",
	})
	r, err := repo.Open(filepath.Join(fixture.Dir("nginx"), "broken"))
	if err != nil {
		t.Fatal(err)
	}
	more, err := Scan(r)
	if err != nil {
		t.Fatal(err)
	}
	fs = append(fs, more...)
	if len(fs) != 7 {
		t.Fatalf("got %d findings, want 7", len(fs))
	}
	for _, f := range fs {
		wantSafe := f.Rule == finding.RuleNginxECDHCurve && f.Status == finding.Fixable
		if (f.Safe != nil) != wantSafe || (f.SafeProposed != "") != wantSafe {
			t.Errorf("%s:%d %s %s: safe %+v, safe proposed %q", f.File, f.Line, f.Rule, f.Status, f.Safe, f.SafeProposed)
		}
	}
}
