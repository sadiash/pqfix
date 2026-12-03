package haproxy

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
	fixture.Check(t, "haproxy", PQGroup)
	fixture.CheckScan(t, "haproxy", Scan)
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

// want is the part of a finding a test case checks. An empty New means the
// finding has no fix.
type want struct {
	file     string
	line     int
	status   finding.Status
	current  string
	proposed string
	new      string
	reason   string // a substring of Reason
}

func TestScan(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{
			name:  "bind curves",
			files: map[string]string{"haproxy.cfg": "frontend fe\n    bind :443 ssl crt /c.pem curves X25519:P-256\n"},
			want: []want{{"haproxy.cfg", 2, finding.Fixable, "X25519:P-256", "X25519MLKEM768:X25519:P-256",
				"    bind :443 ssl crt /c.pem curves X25519MLKEM768:X25519:P-256", "this frontend"}},
		},
		{
			name:  "global bind curves",
			files: map[string]string{"haproxy.cfg": "global\n\tssl-default-bind-curves\tX25519:prime256v1\n"},
			want: []want{{"haproxy.cfg", 2, finding.Fixable, "X25519:prime256v1", "X25519MLKEM768:X25519:prime256v1",
				"\tssl-default-bind-curves\tX25519MLKEM768:X25519:prime256v1", "ssl-default-bind-curves"}},
		},
		{
			name:  "global server curves are for backends",
			files: map[string]string{"haproxy.cfg": "global\n  ssl-default-server-curves P-256\n"},
			want: []want{{"haproxy.cfg", 2, finding.Fixable, "P-256", "X25519MLKEM768:P-256",
				"  ssl-default-server-curves X25519MLKEM768:P-256", "backend"}},
		},
		{
			name: "server and default-server curves are for backends",
			files: map[string]string{"haproxy.cfg": "backend app\n" +
				"  default-server ssl verify none curves X25519\n" +
				"  server s1 10.0.0.1:443 ssl curves P-256:P-384 check\n"},
			want: []want{
				{"haproxy.cfg", 2, finding.Fixable, "X25519", "X25519MLKEM768:X25519",
					"  default-server ssl verify none curves X25519MLKEM768:X25519", "backend"},
				{"haproxy.cfg", 3, finding.Fixable, "P-256:P-384", "X25519MLKEM768:P-256:P-384",
					"  server s1 10.0.0.1:443 ssl curves X25519MLKEM768:P-256:P-384 check", "backend"},
			},
		},
		{
			name: "already post-quantum, any case",
			files: map[string]string{"haproxy.cfg": "global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n" +
				"frontend fe\n  bind :443 ssl crt /c.pem curves x25519mlkem768:P-256\n" +
				"  bind :8443 ssl crt /c.pem curves X25519:x25519MLkem768\n"},
		},
		{
			name:  "lower-case classical names are fixed",
			files: map[string]string{"haproxy.cfg": "frontend fe\n  bind :443 ssl crt /c.pem curves x25519:p-256\n"},
			want: []want{{"haproxy.cfg", 2, finding.Fixable, "x25519:p-256", "X25519MLKEM768:x25519:p-256",
				"  bind :443 ssl crt /c.pem curves X25519MLKEM768:x25519:p-256", ""}},
		},
		{
			name: "placeholders are unresolved",
			files: map[string]string{"haproxy.cfg": "global\n  ssl-default-bind-curves \"${CURVES}\"\n" +
				"frontend fe\n  bind :443 ssl crt /c.pem curves $CURVES\n" +
				"  bind :444 ssl crt /c.pem curves {{ haproxy_curves | join(':') }} alpn h2\n" +
				"  bind :445 ssl crt /c.pem curves <%= @curves %>\n"},
			want: []want{
				{"haproxy.cfg", 2, finding.Unresolved, "${CURVES}", "", "", "variable or template"},
				{"haproxy.cfg", 4, finding.Unresolved, "$CURVES", "", "", "variable or template"},
				{"haproxy.cfg", 5, finding.Unresolved, "{{ haproxy_curves | join(':') }}", "", "", "variable or template"},
				{"haproxy.cfg", 6, finding.Unresolved, "<%= @curves %>", "", "", "variable or template"},
			},
		},
		{
			name: "trailing comment and quotes are kept",
			files: map[string]string{"haproxy.cfg": "frontend fe\n" +
				"  bind :443 ssl crt /c.pem curves X25519:P-256   # set by ops\n" +
				"  bind :444 ssl crt /c.pem curves \"X25519:P-256\"\n"},
			want: []want{
				{"haproxy.cfg", 2, finding.Fixable, "X25519:P-256", "X25519MLKEM768:X25519:P-256",
					"  bind :443 ssl crt /c.pem curves X25519MLKEM768:X25519:P-256   # set by ops", ""},
				{"haproxy.cfg", 3, finding.Fixable, "X25519:P-256", "X25519MLKEM768:X25519:P-256",
					"  bind :444 ssl crt /c.pem curves \"X25519MLKEM768:X25519:P-256\"", ""},
			},
		},
		{
			name: "commented-out lines and comments are ignored",
			files: map[string]string{"haproxy.cfg": "global\n" +
				"  # ssl-default-bind-curves X25519:P-256\n" +
				"#ssl-default-server-curves P-256\n" +
				"frontend fe\n" +
				"  #bind :443 ssl crt /c.pem curves X25519\n" +
				"  bind :443 ssl crt /c.pem # curves X25519\n"},
		},
		{
			name:  "CRLF line endings",
			files: map[string]string{"haproxy.cfg": "frontend fe\r\n  bind :443 ssl crt /c.pem curves P-256\r\n"},
			want: []want{{"haproxy.cfg", 2, finding.Fixable, "P-256", "X25519MLKEM768:P-256",
				"  bind :443 ssl crt /c.pem curves X25519MLKEM768:P-256", ""}},
		},
		{
			name: "ecdhe without curves is unresolved",
			files: map[string]string{"haproxy.cfg": "frontend fe\n" +
				"  bind :443 ssl crt /c.pem ecdhe secp384r1\n" +
				"  bind :444 ssl crt /c.pem ecdhe P-256 curves X25519:P-256\n" +
				"  bind :445 ssl crt /c.pem ecdhe X25519MLKEM768\n"},
			want: []want{
				{"haproxy.cfg", 2, finding.Unresolved, "secp384r1", "", "",
					"replace \"ecdhe secp384r1\" with \"curves X25519MLKEM768:secp384r1\""},
				{"haproxy.cfg", 3, finding.Fixable, "X25519:P-256", "X25519MLKEM768:X25519:P-256",
					"  bind :444 ssl crt /c.pem ecdhe P-256 curves X25519MLKEM768:X25519:P-256", "bind line"},
			},
		},
		{
			name: "ecdhe is ignored when the global bind curves are set",
			files: map[string]string{"haproxy.cfg": "global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n" +
				"frontend fe\n  bind :443 ssl crt /c.pem ecdhe secp384r1\n"},
		},
		{
			name: "file without HAProxy keywords",
			files: map[string]string{
				"setup.cfg":      "[metadata]\nname = demo\nserver s1 host curves X25519:P-256\n",
				"tool/x.cfg":     "backend = sqlite\ncurves X25519\n",
				"haproxy/README": "Use ssl-default-bind-curves in the global section.\n",
			},
		},
		{
			name: "file patterns",
			files: map[string]string{
				"deploy/lb.cfg.j2":              "frontend fe\n  bind :443 ssl crt /c.pem curves P-256\n",
				"conf/haproxy-edge.conf":        "frontend fe\n  bind :443 ssl crt /c.pem curves P-256\n",
				"haproxy/conf.d/10-backends":    "backend app\n  server s1 10.0.0.1:443 ssl curves P-256\n",
				"nginx/site.conf":               "frontend fe\n  bind :443 ssl crt /c.pem curves P-256\n",
				"docs/haproxy-example.cfg.tmpl": "listen web :443\n  bind :443 ssl crt /c.pem curves P-384\n",
			},
			want: []want{
				{"conf/haproxy-edge.conf", 2, finding.Fixable, "P-256", "X25519MLKEM768:P-256", "  bind :443 ssl crt /c.pem curves X25519MLKEM768:P-256", ""},
				{"deploy/lb.cfg.j2", 2, finding.Fixable, "P-256", "X25519MLKEM768:P-256", "  bind :443 ssl crt /c.pem curves X25519MLKEM768:P-256", ""},
				{"docs/haproxy-example.cfg.tmpl", 2, finding.Fixable, "P-384", "X25519MLKEM768:P-384", "  bind :443 ssl crt /c.pem curves X25519MLKEM768:P-384", ""},
				{"haproxy/conf.d/10-backends", 2, finding.Fixable, "P-256", "X25519MLKEM768:P-256", "  server s1 10.0.0.1:443 ssl curves X25519MLKEM768:P-256", ""},
			},
		},
		{
			name: "several findings in one file",
			files: map[string]string{"haproxy.cfg": "global\n" +
				"    ssl-default-bind-curves X25519:P-256\n" +
				"    ssl-default-server-curves X25519:P-256\n" +
				"\n" +
				"frontend https\n" +
				"    bind :443 ssl crt /c.pem curves P-384\n" +
				"    bind :8443 ssl crt /c.pem\n" +
				"    default_backend app\n" +
				"\n" +
				"backend app\n" +
				"    server app1 10.0.0.10:8443 ssl curves P-256 check\n"},
			want: []want{
				{"haproxy.cfg", 2, finding.Fixable, "X25519:P-256", "X25519MLKEM768:X25519:P-256", "    ssl-default-bind-curves X25519MLKEM768:X25519:P-256", ""},
				{"haproxy.cfg", 3, finding.Fixable, "X25519:P-256", "X25519MLKEM768:X25519:P-256", "    ssl-default-server-curves X25519MLKEM768:X25519:P-256", ""},
				{"haproxy.cfg", 6, finding.Fixable, "P-384", "X25519MLKEM768:P-384", "    bind :443 ssl crt /c.pem curves X25519MLKEM768:P-384", ""},
				{"haproxy.cfg", 11, finding.Fixable, "P-256", "X25519MLKEM768:P-256", "    server app1 10.0.0.10:8443 ssl curves X25519MLKEM768:P-256 check", ""},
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
	if f.Rule != finding.RuleHAProxyCurves {
		t.Errorf("rule %q", f.Rule)
	}
	if f.Status != w.status {
		t.Errorf("%s:%d: status %s, want %s", f.File, f.Line, f.Status, w.status)
	}
	if f.Current != w.current {
		t.Errorf("%s:%d: current %q, want %q", f.File, f.Line, f.Current, w.current)
	}
	if f.Proposed != w.proposed {
		t.Errorf("%s:%d: proposed %q, want %q", f.File, f.Line, f.Proposed, w.proposed)
	}
	if !strings.Contains(f.Reason, w.reason) || !strings.HasSuffix(f.Reason, ".") {
		t.Errorf("%s:%d: reason %q, want it to contain %q and end with a period", f.File, f.Line, f.Reason, w.reason)
	}
	if w.new == "" {
		if f.Fix != nil {
			t.Errorf("%s:%d: unexpected fix %+v", f.File, f.Line, f.Fix)
		}
		return
	}
	if f.Fix == nil {
		t.Fatalf("%s:%d: no fix", f.File, f.Line)
	}
	if f.Requires != "OpenSSL 3.5 or later" {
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
