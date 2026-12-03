package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
)

var sample = []finding.Finding{
	{
		File: "deploy/nginx.conf", Line: 9, Rule: finding.RuleNginxECDHCurve,
		Status: finding.Fixable, Current: "X25519:prime256v1", Proposed: "X25519MLKEM768:X25519:prime256v1",
		Reason:   "ssl_ecdh_curve lists groups without X25519MLKEM768.",
		Requires: "OpenSSL 3.5 or later",
		Fix:      &finding.Fix{Old: "    ssl_ecdh_curve X25519:prime256v1;", New: "    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"},
	},
	{
		File: "infra/lb.tf", Line: 5, Rule: finding.RuleTerraformSSLPolicy,
		Status: finding.Unresolved, Current: "var.ssl_policy",
		Reason: "ssl_policy comes from a variable, so pqfix cannot check it.",
	},
}

func TestText(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, sample); err != nil {
		t.Fatal(err)
	}
	want := `deploy/nginx.conf:9  nginx/ssl-ecdh-curve  fixable
  ssl_ecdh_curve lists groups without X25519MLKEM768.
  - ssl_ecdh_curve X25519:prime256v1;
  + ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
  Needs OpenSSL 3.5 or later.

infra/lb.tf:5  terraform/aws-lb-ssl-policy  unresolved
  ssl_policy comes from a variable, so pqfix cannot check it.

2 findings: 1 fixable, 1 unresolved. Run pqfix --write to apply the fixable ones.
`
	if b.String() != want {
		t.Errorf("Text output:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestTextNone(t *testing.T) {
	var b bytes.Buffer
	Text(&b, nil)
	if !strings.HasPrefix(b.String(), "No settings") {
		t.Errorf("got %q", b.String())
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := JSON(&b, sample, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Version  string            `json:"version"`
		Findings []finding.Finding `json:"findings"`
		Summary  map[string]int    `json:"summary"`
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != "1.2.3" || len(got.Findings) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got.Findings[0].Fix == nil || got.Findings[1].Fix != nil {
		t.Errorf("fix fields wrong: %+v", got.Findings)
	}
	want := map[string]int{"fixable": 1, "unresolved": 1, "needs-upgrade": 0}
	for k, v := range want {
		if got.Summary[k] != v {
			t.Errorf("summary[%s] = %d, want %d", k, got.Summary[k], v)
		}
	}
}

func TestJSONEmptyIsArray(t *testing.T) {
	var b bytes.Buffer
	JSON(&b, nil, "dev")
	if !strings.Contains(b.String(), `"findings": []`) {
		t.Errorf("empty findings should print [], got %s", b.String())
	}
}

func TestSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := SARIF(&b, sample, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad log: %+v", log)
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != len(finding.Rules) {
		t.Errorf("rules = %d, want %d", len(run.Tool.Driver.Rules), len(finding.Rules))
	}
	if len(run.Results) != 2 {
		t.Fatalf("results = %d", len(run.Results))
	}
	r0 := run.Results[0]
	if run.Tool.Driver.Rules[r0.RuleIndex].ID != r0.RuleID {
		t.Errorf("ruleIndex %d does not point at %s", r0.RuleIndex, r0.RuleID)
	}
	if r0.Level != "warning" || run.Results[1].Level != "note" {
		t.Errorf("levels = %s, %s", r0.Level, run.Results[1].Level)
	}
	loc := r0.Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "deploy/nginx.conf" || loc.Region.StartLine != 9 {
		t.Errorf("location = %+v", loc)
	}
}

func TestSARIFUnknownRule(t *testing.T) {
	err := SARIF(&bytes.Buffer{}, []finding.Finding{{Rule: "nope", Line: 1}}, "dev")
	if err == nil {
		t.Error("want error for unknown rule")
	}
}
