package terraform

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
	fixture.Check(t, "terraform", RecommendedPolicy)
	fixture.CheckScan(t, "terraform", Scan)
}

// want is one expected finding. An empty Old means no fix is expected.
type want struct {
	file    string
	line    int
	status  finding.Status
	current string
	old     string
	new     string
	reason  string // a substring of Reason
}

func TestScan(t *testing.T) {
	const rec = `"` + RecommendedPolicy + `"`
	tests := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{
			name: "lb listener with old policy",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-2-2021-06",
				old:     `  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"`,
				new:     `  ssl_policy = ` + rec,
				reason:  "ssl_policy ELBSecurityPolicy-TLS13-1-2-2021-06 does not offer post-quantum key exchange; the new policy drops older TLS 1.2 ciphers",
			}},
		},
		{
			name: "alb listener with legacy policy",
			files: map[string]string{"lb.tf": `resource "aws_alb_listener" "a" {
  protocol   = "https"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
`},
			want: []want{{
				file: "lb.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-2016-08",
				old:     `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
				new:     `  ssl_policy = ` + rec,
				reason:  "drops TLS 1.0, TLS 1.1 and older ciphers",
			}},
		},
		{
			name: "compatible policy gets no client warning",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
				old:     `  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"`,
				new:     `  ssl_policy = ` + rec,
				reason:  "ssl_policy ELBSecurityPolicy-TLS13-1-2-Res-2021-06 does not offer post-quantum key exchange.",
			}},
		},
		{
			name: "FIPS policy gets the FIPS post-quantum policy",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
				old:     `  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04"`,
				new:     `  ssl_policy = "` + RecommendedFIPSPolicy + `"`,
			}},
		},
		{
			name: "HTTP listener is ignored",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTP"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
`},
		},
		{
			name: "TLS listener on a network load balancer",
			files: map[string]string{"nlb.tf": `resource "aws_lb_listener" "tls" {
  port       = 443
  protocol   = "TLS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-2021-06"
}
`},
			want: []want{{
				file: "nlb.tf", line: 4, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-0-2021-06",
				old:     `  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-2021-06"`,
				new:     `  ssl_policy = ` + rec,
				reason:  "drops TLS 1.0, TLS 1.1",
			}},
		},
		{
			name: "variable policy is unresolved",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = var.ssl_policy
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Unresolved,
				current: "var.ssl_policy", reason: "cannot know its value",
			}},
		},
		{
			name: "interpolated policy is unresolved",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "${var.x}"
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Unresolved,
				current: `"${var.x}"`, reason: "cannot know its value",
			}},
		},
		{
			name: "function call policy is unresolved",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = lookup(local.policies, "prod")
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Unresolved,
				current: `lookup(local.policies, "prod")`, reason: "cannot know its value",
			}},
		},
		{
			name: "missing policy is unresolved at the block header",
			files: map[string]string{"main.tf": `# listener

resource "aws_lb_listener" "a" {
  port     = 443
  protocol = "HTTPS"
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Unresolved,
				reason: `set ssl_policy = "` + RecommendedPolicy + `"`,
			}},
		},
		{
			name: "missing policy with unknown protocol is ignored",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol = var.protocol
}
`},
		},
		{
			name: "policy with non-literal protocol is checked",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = var.protocol
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
`},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-2016-08",
				old:     `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
				new:     `  ssl_policy = ` + rec,
			}},
		},
		{
			name: "post-quantum policy gives no finding",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09"
}
`},
		},
		{
			name: "aligned equals and trailing comment are kept",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08" # set by the security team
}
`},
			want: []want{{
				file: "main.tf", line: 4, status: finding.Fixable,
				current: "ELBSecurityPolicy-2016-08",
				old:     `  ssl_policy        = "ELBSecurityPolicy-2016-08" # set by the security team`,
				new:     `  ssl_policy        = ` + rec + ` # set by the security team`,
			}},
		},
		{
			name: "CRLF line endings",
			files: map[string]string{"main.tf": "resource \"aws_lb_listener\" \"a\" {\r\n" +
				"  protocol   = \"HTTPS\"\r\n" +
				"  ssl_policy = \"ELBSecurityPolicy-2016-08\"\r\n" +
				"}\r\n"},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-2016-08",
				old:     `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
				new:     `  ssl_policy = ` + rec,
			}},
		},
		{
			name: "unparseable file is skipped",
			files: map[string]string{
				"bad.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
`,
				"notes.txt": `ssl_policy = "ELBSecurityPolicy-2016-08"`,
			},
		},
		{
			name: "two listeners in one file and one in a module",
			files: map[string]string{
				"main.tf": `resource "aws_lb_listener" "a" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_target_group" "t" {
  protocol = "HTTPS"
}

resource "aws_alb_listener" "b" {
  protocol   = "TLS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-2021-06"
}
`,
				"modules/lb/listener.tf": `resource "aws_lb_listener" "m" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10"
}
`,
			},
			want: []want{
				{
					file: "main.tf", line: 3, status: finding.Fixable,
					current: "ELBSecurityPolicy-2016-08",
					old:     `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
					new:     `  ssl_policy = ` + rec,
				},
				{
					file: "main.tf", line: 12, status: finding.Fixable,
					current: "ELBSecurityPolicy-TLS13-1-3-2021-06",
					old:     `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-2021-06"`,
					new:     `  ssl_policy = ` + rec,
				},
				{
					file: "modules/lb/listener.tf", line: 3, status: finding.Fixable,
					current: "ELBSecurityPolicy-FS-1-2-Res-2020-10",
					old:     `  ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10"`,
					new:     `  ssl_policy = ` + rec,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.files {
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
			got, err := Scan(r)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tc.want), got)
			}
			for i, w := range tc.want {
				checkFinding(t, got[i], w)
			}
		})
	}
}

func checkFinding(t *testing.T, f finding.Finding, w want) {
	t.Helper()
	if f.File != w.file || f.Line != w.line {
		t.Errorf("finding at %s:%d, want %s:%d", f.File, f.Line, w.file, w.line)
	}
	if f.Rule != finding.RuleTerraformSSLPolicy {
		t.Errorf("rule %q, want %q", f.Rule, finding.RuleTerraformSSLPolicy)
	}
	if f.Status != w.status {
		t.Errorf("status %s, want %s", f.Status, w.status)
	}
	if f.Current != w.current {
		t.Errorf("current %q, want %q", f.Current, w.current)
	}
	if !strings.HasSuffix(f.Reason, ".") {
		t.Errorf("reason %q does not end in a period", f.Reason)
	}
	if !strings.Contains(f.Reason, w.reason) {
		t.Errorf("reason %q does not contain %q", f.Reason, w.reason)
	}
	if w.status != finding.Fixable {
		if f.Fix != nil || f.Proposed != "" {
			t.Errorf("unexpected fix %+v proposed %q", f.Fix, f.Proposed)
		}
		return
	}
	if f.Fix == nil {
		t.Fatalf("no fix")
	}
	if f.Fix.Old != w.old {
		t.Errorf("fix old %q, want %q", f.Fix.Old, w.old)
	}
	if f.Fix.New != w.new {
		t.Errorf("fix new %q, want %q", f.Fix.New, w.new)
	}
	if !strings.Contains(f.Fix.New, `"`+f.Proposed+`"`) {
		t.Errorf("fix new %q does not hold proposed %q", f.Fix.New, f.Proposed)
	}
}

func TestPQPoliciesContainRecommended(t *testing.T) {
	for _, p := range []string{RecommendedPolicy, RecommendedFIPSPolicy} {
		found := false
		for _, q := range PQPolicies {
			found = found || q == p
		}
		if !found {
			t.Errorf("%s is not in PQPolicies", p)
		}
	}
	for _, q := range PQPolicies {
		if !strings.Contains(q, "PQ") {
			t.Errorf("%s has no PQ in its name", q)
		}
	}
}
