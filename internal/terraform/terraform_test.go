package terraform

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
	"github.com/sadiash/pqfix/internal/fixture"
	"github.com/sadiash/pqfix/internal/repo"
)

func TestFixtures(t *testing.T) {
	fixture.Check(t, "terraform", "-PQ-")
	fixture.CheckScan(t, "terraform", Scan)
}

// want is one expected finding. Old and New are checked only for Fixable.
type want struct {
	file     string
	line     int
	status   finding.Status
	current  string
	proposed string
	old      string
	new      string
	reason   string // a substring of Reason
	noReason string // a substring Reason must not hold
}

// listener returns a one-listener file with the given ssl_policy line.
func listener(protocol, policyLine string) string {
	return "resource \"aws_lb_listener\" \"a\" {\n" +
		"  protocol   = \"" + protocol + "\"\n" +
		policyLine + "\n" +
		"}\n"
}

func TestScan(t *testing.T) {
	const rec = `"` + RecommendedPolicy + `"`
	const compat = "old clients may fail"
	tests := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{
			name:  "alb listener with legacy policy",
			files: map[string]string{"lb.tf": strings.Replace(listener("https", `  ssl_policy = "ELBSecurityPolicy-2016-08"`), "aws_lb_listener", "aws_alb_listener", 1)},
			want: []want{{
				file: "lb.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-2016-08", proposed: RecommendedPolicy,
				old:    `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
				new:    `  ssl_policy = ` + rec,
				reason: "ssl_policy ELBSecurityPolicy-2016-08 does not offer post-quantum key exchange; the new policy drops TLS 1.0, TLS 1.1 and older ciphers, so old clients may fail to connect.",
			}},
		},
		{
			name:  "no twin and TLS 1.2 only, nothing lost",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10"`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-FS-1-2-Res-2020-10", proposed: RecommendedPolicy,
				old:      `  ssl_policy = "ELBSecurityPolicy-FS-1-2-Res-2020-10"`,
				new:      `  ssl_policy = ` + rec,
				noReason: compat,
			}},
		},
		{
			name:  "no twin, FIPS",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04"`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04", proposed: RecommendedFIPSPolicy,
				old:    `  ssl_policy = "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04"`,
				new:    `  ssl_policy = "` + RecommendedFIPSPolicy + `"`,
				reason: "drops TLS 1.1 and older ciphers",
			}},
		},
		{
			name:  "unknown TLS 1.3-only policy keeps TLS 1.2 off",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-2030-01"`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-3-2030-01", proposed: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
				old:    `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-2030-01"`,
				new:    `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"`,
				reason: "pqfix does not know ELBSecurityPolicy-TLS13-1-3-2030-01",
			}},
		},
		{
			name:  "unknown FIPS TLS 1.3-only policy",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-FIPS-2030-01"`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-3-FIPS-2030-01", proposed: "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
				old: `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-FIPS-2030-01"`,
				new: `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09"`,
			}},
		},
		{
			name:  "HTTP listener is ignored",
			files: map[string]string{"main.tf": listener("HTTP", `  ssl_policy = "ELBSecurityPolicy-2016-08"`)},
		},
		{
			name: "TLS listener on a network load balancer",
			files: map[string]string{"nlb.tf": `resource "aws_lb_listener" "tls" {
  port       = 443
  protocol   = "TLS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-1-2021-06"
}
`},
			want: []want{{
				file: "nlb.tf", line: 4, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-1-2021-06", proposed: RecommendedPolicy,
				old:    `  ssl_policy = "ELBSecurityPolicy-TLS13-1-1-2021-06"`,
				new:    `  ssl_policy = ` + rec,
				reason: "drops TLS 1.1 and older ciphers",
			}},
		},
		{
			name:  "variable policy is unresolved",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = var.ssl_policy`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Unresolved,
				current: "var.ssl_policy", reason: "cannot know its value",
			}},
		},
		{
			name:  "interpolated policy is unresolved",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = "${var.x}"`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Unresolved,
				current: `"${var.x}"`, reason: "cannot know its value",
			}},
		},
		{
			name:  "function call with no policy literal is unresolved",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = lookup(local.policies, "prod")`)},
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
				current: "ELBSecurityPolicy-2016-08", proposed: RecommendedPolicy,
				old: `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
				new: `  ssl_policy = ` + rec,
			}},
		},
		{
			name:  "post-quantum policy gives no finding",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09"`)},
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
				current: "ELBSecurityPolicy-2016-08", proposed: RecommendedPolicy,
				old: `  ssl_policy        = "ELBSecurityPolicy-2016-08" # set by the security team`,
				new: `  ssl_policy        = ` + rec + ` # set by the security team`,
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
				current: "ELBSecurityPolicy-2016-08", proposed: RecommendedPolicy,
				old: `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
				new: `  ssl_policy = ` + rec,
			}},
		},
		{
			name: "unparseable file is skipped",
			files: map[string]string{
				"bad.tf":    strings.TrimSuffix(listener("HTTPS", `  ssl_policy = "ELBSecurityPolicy-2016-08"`), "}\n"),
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
				"modules/lb/listener.tf": listener("HTTPS", `  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"`),
			},
			want: []want{
				{
					file: "main.tf", line: 3, status: finding.Fixable,
					current: "ELBSecurityPolicy-2016-08", proposed: RecommendedPolicy,
					old: `  ssl_policy = "ELBSecurityPolicy-2016-08"`,
					new: `  ssl_policy = ` + rec,
				},
				{
					file: "main.tf", line: 12, status: finding.Fixable,
					current: "ELBSecurityPolicy-TLS13-1-3-2021-06", proposed: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
					old: `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-2021-06"`,
					new: `  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"`,
				},
				{
					file: "modules/lb/listener.tf", line: 3, status: finding.Fixable,
					current: "ELBSecurityPolicy-TLS-1-2-2017-01", proposed: RecommendedPolicy,
					old:    `  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"`,
					new:    `  ssl_policy = ` + rec,
					reason: "drops older TLS 1.2 ciphers such as CBC",
				},
			},
		},
		{
			name: "terraform-aws-alb listener expression",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "this" {
  for_each = { for k, v in var.listeners : k => v if local.create }

  port       = try(each.value.port, var.default_port)
  protocol   = try(each.value.protocol, var.default_protocol)
  ssl_policy = contains(["HTTPS", "TLS"], coalesce(each.value.protocol, var.default_protocol)) ? coalesce(each.value.ssl_policy, "ELBSecurityPolicy-TLS13-1-3-2021-06") : each.value.ssl_policy
}
`},
			want: []want{{
				file: "main.tf", line: 6, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-3-2021-06", proposed: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
				old:      `  ssl_policy = contains(["HTTPS", "TLS"], coalesce(each.value.protocol, var.default_protocol)) ? coalesce(each.value.ssl_policy, "ELBSecurityPolicy-TLS13-1-3-2021-06") : each.value.ssl_policy`,
				new:      `  ssl_policy = contains(["HTTPS", "TLS"], coalesce(each.value.protocol, var.default_protocol)) ? coalesce(each.value.ssl_policy, "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09") : each.value.ssl_policy`,
				reason:   "falls back to ELBSecurityPolicy-TLS13-1-3-2021-06, which does not offer post-quantum key exchange; the rest of the expression still decides the final value.",
				noReason: compat,
			}},
		},
		{
			name:  "two non-PQ literals on one line give one finding",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = var.strict ? "ELBSecurityPolicy-TLS13-1-3-2021-06" : "ELBSecurityPolicy-2016-08"`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Fixable,
				current:  "ELBSecurityPolicy-TLS13-1-3-2021-06, ELBSecurityPolicy-2016-08",
				proposed: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09, " + RecommendedPolicy,
				old:      `  ssl_policy = var.strict ? "ELBSecurityPolicy-TLS13-1-3-2021-06" : "ELBSecurityPolicy-2016-08"`,
				new:      `  ssl_policy = var.strict ? "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09" : ` + rec,
				reason:   "the new policy for ELBSecurityPolicy-2016-08 drops TLS 1.0, TLS 1.1 and older ciphers",
			}},
		},
		{
			name: "literals on separate lines give one finding each",
			files: map[string]string{"main.tf": `resource "aws_lb_listener" "a" {
  protocol = "HTTPS"
  ssl_policy = (var.strict
    ? "ELBSecurityPolicy-TLS13-1-3-2021-06"
    : "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")
}
`},
			want: []want{{
				file: "main.tf", line: 4, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-3-2021-06", proposed: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
				old: `    ? "ELBSecurityPolicy-TLS13-1-3-2021-06"`,
				new: `    ? "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"`,
			}},
		},
		{
			name:  "expression with only PQ literals and module inputs gives no finding",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = coalesce(each.value.ssl_policy, var.ssl_policy, "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09")`)},
		},
		{
			name:  "expression with only PQ literals and a local is unresolved",
			files: map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = coalesce(local.policy, "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09")`)},
			want: []want{{
				file: "main.tf", line: 3, status: finding.Unresolved,
				current: `coalesce(local.policy, "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09")`, reason: "cannot know its value",
			}},
		},
		{
			name: "variable default",
			files: map[string]string{"variables.tf": `variable "listener_ssl_policy" {
  description = "TLS policy"
  type        = string
  default     = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
}
`},
			want: []want{{
				file: "variables.tf", line: 4, status: finding.Fixable,
				current: "ELBSecurityPolicy-TLS13-1-2-Res-2021-06", proposed: RecommendedPolicy,
				old:      `  default     = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"`,
				new:      `  default     = ` + rec,
				reason:   "Variable listener_ssl_policy defaults to ELBSecurityPolicy-TLS13-1-2-Res-2021-06, which does not offer post-quantum key exchange; a caller that sets listener_ssl_policy still decides the final value.",
				noReason: compat,
			}},
		},
		{
			name: "variable default, mixed case name",
			files: map[string]string{"variables.tf": `variable "ALB_TLS_POLICY" {
  default = "ELBSecurityPolicy-2016-08"
}
`},
			want: []want{{
				file: "variables.tf", line: 2, status: finding.Fixable,
				current: "ELBSecurityPolicy-2016-08", proposed: RecommendedPolicy,
				old:    `  default = "ELBSecurityPolicy-2016-08"`,
				new:    `  default = ` + rec,
				reason: "drops TLS 1.0, TLS 1.1 and older ciphers",
			}},
		},
		{
			name: "variable default already PQ",
			files: map[string]string{"variables.tf": `variable "ssl_policy" {
  default = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}
`},
		},
		{
			name: "variable without a policy name is ignored",
			files: map[string]string{"variables.tf": `variable "name" {
  default = "ELBSecurityPolicy-2016-08"
}
`},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scanFiles(t, tc.files)
			if len(got) != len(tc.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tc.want), got)
			}
			for i, w := range tc.want {
				checkFinding(t, got[i], w)
			}
		})
	}
}

// TestTwins checks that each policy with a post-quantum twin gets that twin,
// with no warning for clients.
func TestTwins(t *testing.T) {
	twins := map[string]string{
		"ELBSecurityPolicy-TLS13-1-3-2021-06":                       "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-2021-06":                       "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-Res-2021-06":                   "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06":                  "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06":                  "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-0-2021-06":                       "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04":                  "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04":                  "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04":              "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04":             "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04":             "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04":             "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04":                  "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07":          "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
		"ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07":          "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07",
		"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07": "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07": "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07": "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
		"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07": "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
	}
	for old, twin := range twins {
		t.Run(old, func(t *testing.T) {
			got := scanFiles(t, map[string]string{"main.tf": listener("HTTPS", `  ssl_policy = "`+old+`"`)})
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			checkFinding(t, got[0], want{
				file: "main.tf", line: 3, status: finding.Fixable,
				current: old, proposed: twin,
				old:      `  ssl_policy = "` + old + `"`,
				new:      `  ssl_policy = "` + twin + `"`,
				reason:   "ssl_policy " + old + " does not offer post-quantum key exchange.",
				noReason: "old clients",
			})
		})
	}
}

// TestReplacements checks the table: every target is a PQ policy, no source
// is one, and a TLS 1.3-only source never gets a policy that allows TLS 1.2.
func TestReplacements(t *testing.T) {
	for old, r := range Replacements {
		if slices.Contains(PQPolicies, old) {
			t.Errorf("%s is a PQ policy but has a replacement", old)
		}
		if !slices.Contains(PQPolicies, r.To) {
			t.Errorf("%s maps to %s, which is not in PQPolicies", old, r.To)
		}
		if strings.Contains(old, "FIPS") != strings.Contains(r.To, "FIPS") {
			t.Errorf("%s maps to %s, which changes FIPS", old, r.To)
		}
		if strings.Contains(old, "TLS13-1-3") && !strings.Contains(r.To, "TLS13-1-3") {
			t.Errorf("%s is TLS 1.3-only but maps to %s", old, r.To)
		}
	}
	for _, p := range []string{RecommendedPolicy, RecommendedFIPSPolicy, recommendedTLS13Policy, recommendedTLS13FIPSPolicy} {
		if !slices.Contains(PQPolicies, p) {
			t.Errorf("%s is not in PQPolicies", p)
		}
	}
	for _, q := range PQPolicies {
		if !strings.Contains(q, "PQ") {
			t.Errorf("%s has no PQ in its name", q)
		}
	}
}

func scanFiles(t *testing.T, files map[string]string) []finding.Finding {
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
	got, err := Scan(r)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return got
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
	if w.noReason != "" && strings.Contains(f.Reason, w.noReason) {
		t.Errorf("reason %q contains %q", f.Reason, w.noReason)
	}
	if w.status != finding.Fixable {
		if f.Fix != nil || f.Proposed != "" {
			t.Errorf("unexpected fix %+v proposed %q", f.Fix, f.Proposed)
		}
		return
	}
	if f.Proposed != w.proposed {
		t.Errorf("proposed %q, want %q", f.Proposed, w.proposed)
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
}
