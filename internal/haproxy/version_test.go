package haproxy

import (
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
)

// vwant is a TLS version finding a test expects. An empty new means the
// finding is unresolved.
type vwant struct {
	line     int
	current  string
	proposed string
	new      string
	reason   string // a substring of Reason
}

func TestVersion(t *testing.T) {
	const fe = "frontend fe\n"
	tests := []struct {
		name string
		src  string // the body of haproxy.cfg
		want []vwant
	}{
		{"ssl-max-ver TLSv1.2", fe + "  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.2\n",
			[]vwant{{2, "ssl-max-ver TLSv1.2", "ssl-max-ver TLSv1.3", "  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.3", "bind line"}}},
		{"ssl-max-ver SSLv3 quoted", fe + "  bind :443 ssl crt /c.pem ssl-max-ver \"SSLv3\" alpn h2\n",
			[]vwant{{2, "ssl-max-ver SSLv3", "ssl-max-ver TLSv1.3", "  bind :443 ssl crt /c.pem ssl-max-ver \"TLSv1.3\" alpn h2", ""}}},
		{"no-tlsv13 mid-line", fe + "  bind :443 ssl crt /c.pem no-tlsv13 alpn h2\n",
			[]vwant{{2, "no-tlsv13", "(none)", "  bind :443 ssl crt /c.pem alpn h2", ""}}},
		{"no-tlsv13 before a comment, after a tab", fe + "  bind :443 ssl crt /c.pem\tno-tlsv13  # legacy\n",
			[]vwant{{2, "no-tlsv13", "(none)", "  bind :443 ssl crt /c.pem  # legacy", ""}}},
		{"force-tlsv12", fe + "  bind :443 ssl crt /c.pem force-tlsv12\n",
			[]vwant{{2, "force-tlsv12", "ssl-min-ver TLSv1.2", "  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.2", ""}}},
		{"force-tlsv11", fe + "  bind :443 ssl crt /c.pem force-tlsv11 alpn h2\n",
			[]vwant{{2, "force-tlsv11", "ssl-min-ver TLSv1.1", "  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.1 alpn h2", ""}}},
		{"force-tlsv10", fe + "  bind :443 ssl crt /c.pem force-tlsv10\n",
			[]vwant{{2, "force-tlsv10", "ssl-min-ver TLSv1.0", "  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.0", ""}}},
		{"force-sslv3", fe + "  bind :443 ssl crt /c.pem force-sslv3\n",
			[]vwant{{2, "force-sslv3", "ssl-min-ver SSLv3", "  bind :443 ssl crt /c.pem ssl-min-ver SSLv3", ""}}},
		{"several options, one finding", fe + "  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.0 ssl-max-ver TLSv1.2 no-tlsv13 alpn h2\n",
			[]vwant{{2, "ssl-max-ver TLSv1.2 no-tlsv13", "ssl-max-ver TLSv1.3", "  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.0 ssl-max-ver TLSv1.3 alpn h2", ""}}},
		{"force then lower max", fe + "  bind :443 ssl crt /c.pem force-tlsv11 ssl-max-ver TLSv1.2\n",
			[]vwant{{2, "force-tlsv11 ssl-max-ver TLSv1.2", "ssl-min-ver TLSv1.1 ssl-max-ver TLSv1.3", "  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.1 ssl-max-ver TLSv1.3", ""}}},
		{"max then force", fe + "  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.3 force-tlsv12\n",
			[]vwant{{2, "force-tlsv12", "ssl-min-ver TLSv1.2", "  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.3 ssl-min-ver TLSv1.2", ""}}},
		{"already allows TLS 1.3", fe +
			"  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.3\n" +
			"  bind :444 ssl crt /c.pem force-tlsv13\n" +
			"  bind :445 ssl crt /c.pem ssl-min-ver TLSv1.2\n" +
			"  bind :446 ssl crt /c.pem force-tlsv12 ssl-max-ver TLSv1.3\n" +
			"  bind :447 ssl crt /c.pem no-tlsv10 no-tlsv11\n", nil},
		{"no-tlsv13 ignored beside ssl-min-ver", fe + "  bind :443 ssl crt /c.pem ssl-min-ver TLSv1.2 no-tlsv13\n", nil},
		{"no-tlsv13 ignored under global min", "global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\n" + fe +
			"  bind :443 ssl crt /c.pem no-tlsv13\n", nil},
		{"global bind options", "global\n  ssl-default-bind-options no-sslv3 no-tlsv13 no-tls-tickets\n",
			[]vwant{{2, "no-tlsv13", "(none)", "  ssl-default-bind-options no-sslv3 no-tls-tickets", "ssl-default-bind-options"}}},
		{"global server options are for backends", "global\n  ssl-default-server-options ssl-max-ver TLSv1.2\n",
			[]vwant{{2, "ssl-max-ver TLSv1.2", "ssl-max-ver TLSv1.3", "  ssl-default-server-options ssl-max-ver TLSv1.3", "backend"}}},
		{"server and default-server are for backends", "backend app\n" +
			"  default-server ssl verify none no-tlsv13\n" +
			"  server s1 10.0.0.1:443 ssl force-tlsv12 check\n",
			[]vwant{
				{2, "no-tlsv13", "(none)", "  default-server ssl verify none", "backend"},
				{3, "force-tlsv12", "ssl-min-ver TLSv1.2", "  server s1 10.0.0.1:443 ssl ssl-min-ver TLSv1.2 check", "backend"},
			}},
		{"placeholders are unresolved", "global\n  ssl-default-bind-options {{ haproxy_ssl_opts }}\n" + fe +
			"  bind :443 ssl crt /c.pem ssl-max-ver \"${MAXVER}\"\n" +
			"  bind :444 ssl crt {{ cert }} ssl-min-ver TLSv1.2\n" +
			"  bind :445 ssl crt /c.pem ssl-min-ver $MINVER\n",
			[]vwant{
				{2, "{{ haproxy_ssl_opts }}", "", "", "variable or template"},
				{4, "ssl-max-ver ${MAXVER}", "", "", "variable or template"},
			}},
		{"comments and commented-out lines", "global\n  # ssl-default-bind-options no-tlsv13\n" + fe +
			"  #bind :443 ssl crt /c.pem ssl-max-ver TLSv1.2\n" +
			"  bind :443 ssl crt /c.pem # force-tlsv12\n", nil},
		{"lower-case version is not HAProxy syntax", fe + "  bind :443 ssl crt /c.pem ssl-max-ver tlsv1.2\n", nil},
		{"CRLF line endings", fe + "  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.2\r\n",
			[]vwant{{2, "ssl-max-ver TLSv1.2", "ssl-max-ver TLSv1.3", "  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.3", ""}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []finding.Finding
			for _, f := range scan(t, map[string]string{"haproxy.cfg": tc.src}) {
				if f.Rule == finding.RuleHAProxyTLSVersion {
					got = append(got, f)
				}
			}
			if len(got) != len(tc.want) {
				for _, f := range got {
					t.Logf("got %d %s %q", f.Line, f.Status, f.Current)
				}
				t.Fatalf("got %d findings, want %d", len(got), len(tc.want))
			}
			for i, w := range tc.want {
				checkVersion(t, got[i], w, tc.src)
			}
		})
	}
}

func checkVersion(t *testing.T, f finding.Finding, w vwant, src string) {
	t.Helper()
	if f.Line != w.line {
		t.Errorf("line %d, want %d", f.Line, w.line)
	}
	if f.Current != w.current {
		t.Errorf("%d: current %q, want %q", f.Line, f.Current, w.current)
	}
	if f.Proposed != w.proposed {
		t.Errorf("%d: proposed %q, want %q", f.Line, f.Proposed, w.proposed)
	}
	if !strings.Contains(f.Reason, w.reason) || !strings.HasSuffix(f.Reason, ".") || !strings.Contains(f.Reason, "TLS 1.3") {
		t.Errorf("%d: reason %q, want it to name TLS 1.3, contain %q and end with a period", f.Line, f.Reason, w.reason)
	}
	if w.new == "" {
		if f.Status != finding.Unresolved || f.Fix != nil {
			t.Errorf("%d: status %s fix %+v, want unresolved without a fix", f.Line, f.Status, f.Fix)
		}
		return
	}
	if f.Status != finding.Fixable || f.Fix == nil {
		t.Fatalf("%d: status %s fix %+v, want fixable with a fix", f.Line, f.Status, f.Fix)
	}
	if f.Requires != requires {
		t.Errorf("%d: requires %q", f.Line, f.Requires)
	}
	old := strings.TrimSuffix(strings.Split(src, "\n")[w.line-1], "\r")
	if f.Fix.Old != old {
		t.Errorf("%d: fix old %q, want %q", f.Line, f.Fix.Old, old)
	}
	if f.Fix.New != w.new {
		t.Errorf("%d: fix new %q, want %q", f.Line, f.Fix.New, w.new)
	}
}

// A line with both an old curve list and a TLS 1.2 cap gives one finding per
// rule. Each Fix replaces the original line.
func TestCurvesAndVersionOnOneLine(t *testing.T) {
	fs := scan(t, map[string]string{"haproxy.cfg": "frontend fe\n  bind :443 ssl crt /c.pem curves P-256 ssl-max-ver TLSv1.2\n"})
	if len(fs) != 2 || fs[0].Rule != finding.RuleHAProxyCurves || fs[1].Rule != finding.RuleHAProxyTLSVersion {
		t.Fatalf("got %+v, want a curves finding then a version finding", fs)
	}
}
