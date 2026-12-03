package target

import (
	"strings"
	"testing"

	"github.com/sadiash/pqfix/internal/finding"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"3.5":                         "3.5.0",
		"3.5.9":                       "3.5.9",
		"OpenSSL 3.0.15 3 Sep 2024":   "3.0.15",
		" OpenSSL 3.6.5 29 Sep 2026)": "3.6.5",
	} {
		v, err := Parse(in)
		if err != nil || v.String() != want {
			t.Errorf("Parse(%q) = %v, %v; want %s", in, v, err, want)
		}
	}
	if _, err := Parse("latest"); err == nil {
		t.Error("Parse(latest) should fail")
	}
}

func TestHasMLKEM(t *testing.T) {
	for in, want := range map[string]bool{"3.0.15": false, "3.4.1": false, "3.5": true, "3.6.5": true, "4.0": true} {
		v, _ := Parse(in)
		if v.HasMLKEM() != want {
			t.Errorf("%s: HasMLKEM = %v", in, !want)
		}
	}
	if (Version{}).HasMLKEM() {
		t.Error("unknown version must not count as 3.5")
	}
}

func TestParseNginx(t *testing.T) {
	out := "nginx version: nginx/1.26.3\nbuilt by gcc 12.2.0\nbuilt with OpenSSL 3.0.15 3 Sep 2024\nTLS SNI support enabled\n"
	if v, ok := parseNginx(out); !ok || v.String() != "3.0.15" {
		t.Errorf("built with: %v %v", v, ok)
	}
	out = "built with OpenSSL 3.0.13 30 Jan 2024 (running with OpenSSL 3.5.9 1 Jul 2026)\n"
	if v, ok := parseNginx(out); !ok || v.String() != "3.5.9" {
		t.Errorf("running with: %v %v", v, ok)
	}
	if _, ok := parseNginx("nginx version: nginx/1.26.3\n"); ok {
		t.Error("no OpenSSL line should be unknown")
	}
}

func TestParseHAProxy(t *testing.T) {
	out := "HAProxy version 3.5.0\nBuilt with SSL library version : OpenSSL 3.5.10 1 Dec 2026\nRunning on SSL library version : OpenSSL 3.0.22 1 Oct 2026\n"
	if v, ok := parseHAProxy(out); !ok || v.String() != "3.0.22" {
		t.Errorf("running on: %v %v", v, ok)
	}
}

func TestResolve(t *testing.T) {
	fs := []finding.Finding{
		{Rule: finding.RuleNginxECDHCurve, Status: finding.Fixable, Reason: "Curves leave it out.", Requires: "OpenSSL 3.5 or later",
			Proposed: "X25519MLKEM768:X25519", Fix: &finding.Fix{Old: "a", New: "b"},
			SafeProposed: "auto", Safe: &finding.Fix{Old: "a", New: "safe"}},
		{Rule: finding.RuleHAProxyCurves, Status: finding.Fixable, Reason: "x.", Proposed: "X25519MLKEM768:X25519",
			Fix: &finding.Fix{Old: "c", New: "d"}, SafeProposed: "(removed)", Safe: &finding.Fix{Old: "c", New: "e"}},
		{Rule: finding.RuleNginxProtocols, Status: finding.Fixable, Fix: &finding.Fix{Old: "p", New: "q"}},
	}
	v35, _ := Parse("3.5.9")
	v30, _ := Parse("3.0.15")

	// nginx known 3.5, HAProxy known 3.0.
	got := Resolve(fs, Source{v35, "nginx -V"}, Source{v30, "haproxy -vv"})
	if got[0].Fix.New != "b" || got[0].Requires == "" || got[0].Safe != nil {
		t.Errorf("nginx 3.5 should keep the main fix: %+v", got[0])
	}
	if got[1].Fix.New != "e" || got[1].Proposed != "(removed)" || !strings.Contains(got[1].Reason, "haproxy -vv reports OpenSSL 3.0.15") {
		t.Errorf("HAProxy 3.0 should take the safe fix: %+v", got[1])
	}
	if got[2].Fix.New != "q" {
		t.Errorf("findings without Safe must not change: %+v", got[2])
	}

	// Unknown: safe fix, and the Reason says how to opt in.
	got = Resolve(fs, Source{}, Source{})
	if got[0].Fix.New != "safe" || got[0].Proposed != "auto" || got[0].Requires != "" || !strings.Contains(got[0].Reason, "--openssl 3.5") {
		t.Errorf("unknown should take the safe fix: %+v", got[0])
	}
	if fs[0].Fix.New != "b" {
		t.Error("Resolve must not change its input")
	}
}
