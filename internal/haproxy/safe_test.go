package haproxy

import (
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/fixture"
)

// applySafe applies each finding's Safe fix with fixture.Apply.
func applySafe(t *testing.T, src string, fs []finding.Finding) string {
	t.Helper()
	var safe []finding.Finding
	for _, f := range fs {
		if f.Safe == nil {
			t.Fatalf("%s:%d %s has no Safe fix", f.File, f.Line, f.Rule)
		}
		f.Fix = f.Safe
		safe = append(safe, f)
	}
	return fixture.Apply(t, src, safe)
}

func TestSafe(t *testing.T) {
	tests := []struct {
		name, src, want string
		proposed        string
	}{
		{"bind curves mid-line",
			"frontend fe\n  bind :443 ssl crt /c.pem curves X25519:P-256 alpn h2\n",
			"frontend fe\n  bind :443 ssl crt /c.pem alpn h2\n", "(removed)"},
		{"bind curves before a comment, after a tab",
			"frontend fe\n  bind :443 ssl crt /c.pem\tcurves P-256   # ops\n",
			"frontend fe\n  bind :443 ssl crt /c.pem   # ops\n", "(removed)"},
		{"quoted value",
			"frontend fe\n  bind :443 ssl crt /c.pem curves \"X25519:P-256\" alpn h2\n",
			"frontend fe\n  bind :443 ssl crt /c.pem alpn h2\n", "(removed)"},
		{"bind curves with ecdhe drops both",
			"frontend fe\n  bind :443 ssl crt /c.pem ecdhe P-256 curves X25519:P-256\n",
			"frontend fe\n  bind :443 ssl crt /c.pem\n", "(removed)"},
		{"server and default-server",
			"backend app\n  default-server ssl curves X25519\n  server s1 10.0.0.1:443 ssl curves P-256 check\n",
			"backend app\n  default-server ssl\n  server s1 10.0.0.1:443 ssl check\n", "(removed)"},
		{"global bind curves",
			"global\n    ssl-default-bind-curves X25519:P-256\n",
			"global\n    # ssl-default-bind-curves X25519:P-256\n", "(commented out)"},
		{"global server curves, tab and no indent",
			"global\n\tssl-default-server-curves P-256\nssl-default-bind-curves P-384 # old\n",
			"global\n\t# ssl-default-server-curves P-256\n# ssl-default-bind-curves P-384 # old\n", "(commented out)"},
		{"CRLF",
			"frontend fe\r\n  bind :443 ssl crt /c.pem curves P-256\r\n",
			"frontend fe\r\n  bind :443 ssl crt /c.pem\r\n", "(removed)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := scan(t, map[string]string{"haproxy.cfg": tc.src})
			if len(fs) == 0 {
				t.Fatal("no findings")
			}
			for _, f := range fs {
				if f.SafeProposed != tc.proposed {
					t.Errorf("%d: SafeProposed %q, want %q", f.Line, f.SafeProposed, tc.proposed)
				}
				if f.Safe != nil && f.Safe.Old != f.Fix.Old {
					t.Errorf("%d: Safe.Old %q differs from Fix.Old %q", f.Line, f.Safe.Old, f.Fix.Old)
				}
			}
			if got := applySafe(t, tc.src, fs); got != tc.want {
				t.Errorf("got\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

// changed returns the byte range of old that new replaces.
func changed(old, new string) (int, int) {
	p := 0
	for p < len(old) && p < len(new) && old[p] == new[p] {
		p++
	}
	s := 0
	for s < len(old)-p && s < len(new)-p && old[len(old)-1-s] == new[len(new)-1-s] {
		s++
	}
	return p, len(old) - s
}

// The curves Safe edit and the version Fix change different parts of the
// line, so both can be applied.
func TestSafeBesideVersionFix(t *testing.T) {
	src := "frontend fe\n  bind :443 ssl crt /c.pem curves X25519:P-256 ssl-max-ver TLSv1.2 alpn h2\n"
	fs := scan(t, map[string]string{"haproxy.cfg": src})
	if len(fs) != 2 || fs[0].Rule != finding.RuleHAProxyCurves || fs[1].Rule != finding.RuleHAProxyTLSVersion {
		t.Fatalf("got %+v, want a curves finding then a version finding", fs)
	}
	safe, ver := fs[0].Safe, fs[1].Fix
	if safe == nil || ver == nil || fs[1].Safe != nil {
		t.Fatalf("safe %+v, version fix %+v, version safe %+v", safe, ver, fs[1].Safe)
	}
	s0, s1 := changed(safe.Old, safe.New)
	v0, v1 := changed(ver.Old, ver.New)
	if s1 > v0 && v1 > s0 {
		t.Fatalf("edits overlap: safe changes [%d,%d), version fix changes [%d,%d)", s0, s1, v0, v1)
	}
	// Apply the later edit first so the earlier offsets stay valid.
	line := ver.Old
	line = line[:v0] + ver.New[v0:len(ver.New)-(len(ver.Old)-v1)] + line[v1:]
	line = line[:s0] + safe.New[s0:len(safe.New)-(len(safe.Old)-s1)] + line[s1:]
	if want := "  bind :443 ssl crt /c.pem ssl-max-ver TLSv1.3 alpn h2"; line != want {
		t.Errorf("both edits give %q, want %q", line, want)
	}
}

func TestNoSafeOnUnresolvedOrVersion(t *testing.T) {
	fs := scan(t, map[string]string{"haproxy.cfg": "frontend fe\n" +
		"  bind :443 ssl crt /c.pem curves ${CURVES}\n" +
		"  bind :444 ssl crt /c.pem ecdhe P-256\n" +
		"  bind :445 ssl crt /c.pem no-tlsv13\n"})
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3", len(fs))
	}
	for _, f := range fs {
		if f.Safe != nil || f.SafeProposed != "" {
			t.Errorf("%d %s %s: unexpected Safe %+v %q", f.Line, f.Rule, f.Status, f.Safe, f.SafeProposed)
		}
	}
}

// The broken fixture's Safe fix drops the curves option and keeps the rest.
func TestSafeFixture(t *testing.T) {
	for _, p := range fixture.Load(t, "haproxy") {
		fs := scan(t, map[string]string{p.Name: p.Broken})
		got := applySafe(t, p.Broken, fs)
		if strings.Contains(got, "curves") {
			t.Errorf("%s: Safe leaves a curves setting:\n%s", p.Name, got)
		}
		if strings.Count(got, "\n") != strings.Count(p.Broken, "\n") {
			t.Errorf("%s: Safe changes the line count", p.Name)
		}
	}
}
