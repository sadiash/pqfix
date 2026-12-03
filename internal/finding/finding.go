// Package finding defines what a rule reports and the list of rules.
package finding

import "sort"

// Status says what pqfix can do about a finding.
type Status string

const (
	// Fixable means pqfix has a one-line fix and --write will apply it.
	Fixable Status = "fixable"
	// Unresolved means the value comes from a variable, template or
	// environment variable, so pqfix cannot know it and will not patch it.
	Unresolved Status = "unresolved"
	// NeedsUpgrade means the fix needs a newer runtime or toolchain, such
	// as a go.mod below Go 1.24. pqfix reports it but does not patch it.
	NeedsUpgrade Status = "needs-upgrade"
)

// Finding is one setting that blocks post-quantum key exchange.
type Finding struct {
	// File is the path relative to the scan root, with forward slashes.
	File string `json:"file"`
	// Line is 1-based.
	Line int `json:"line"`
	// Rule is one of the IDs in Rules.
	Rule   string `json:"rule"`
	Status Status `json:"status"`
	// Current is the value as written, such as "X25519:prime256v1".
	Current string `json:"current"`
	// Proposed is the value pqfix would write. Empty unless Status is Fixable.
	Proposed string `json:"proposed,omitempty"`
	// Reason is one short sentence a user reads.
	Reason string `json:"reason"`
	// Requires names the runtime the fix needs, such as "OpenSSL 3.5 or later".
	Requires string `json:"requires,omitempty"`
	// Fix is set when Status is Fixable.
	Fix *Fix `json:"fix,omitempty"`

	// Safe is a second fix for settings whose main Fix names
	// X25519MLKEM768 in an OpenSSL group list. OpenSSL before 3.5 rejects
	// that name, and nginx and HAProxy then refuse to start. Safe instead
	// leaves the choice to OpenSSL's defaults, which include X25519MLKEM768
	// from OpenSSL 3.5 and still work on older versions. pqfix uses Safe
	// unless it knows the server's OpenSSL is 3.5 or later.
	Safe *Fix `json:"-"`
	// SafeProposed is the value Safe writes, such as "auto".
	SafeProposed string `json:"-"`
}

// Fix replaces one whole line. Old and New exclude the line ending.
// --write applies a Fix only if the line still reads Old.
type Fix struct {
	Old string `json:"old"`
	New string `json:"new"`
}

// RuleInfo describes a rule for help text and SARIF.
type RuleInfo struct {
	ID      string
	Summary string
}

// Rule IDs.
const (
	RuleTerraformSSLPolicy = "terraform/aws-lb-ssl-policy"
	RuleNginxECDHCurve     = "nginx/ssl-ecdh-curve"
	RuleHAProxyCurves      = "haproxy/curves"
	RuleCaddyCurves        = "caddy/curves"
	RuleGoCurvePreferences = "go/curve-preferences"
	RuleGoVersion          = "go/go-version"

	// Post-quantum key exchange exists only in TLS 1.3, so a setting that
	// rules out TLS 1.3 blocks it too.
	RuleNginxProtocols    = "nginx/ssl-protocols"
	RuleHAProxyTLSVersion = "haproxy/tls-version"
	RuleCaddyProtocols    = "caddy/protocols"
	RuleGoMaxVersion      = "go/max-version"
)

// Rules lists every rule pqfix has.
var Rules = []RuleInfo{
	{RuleTerraformSSLPolicy, "AWS load balancer listener uses an ssl_policy without post-quantum key exchange"},
	{RuleNginxECDHCurve, "nginx ssl_ecdh_curve leaves out X25519MLKEM768"},
	{RuleHAProxyCurves, "HAProxy curve list leaves out X25519MLKEM768"},
	{RuleCaddyCurves, "Caddy tls curves leave out x25519mlkem768"},
	{RuleGoCurvePreferences, "Go tls.Config CurvePreferences leaves out tls.X25519MLKEM768"},
	{RuleGoVersion, "go.mod targets a Go version below 1.24, which lacks tls.X25519MLKEM768"},
	{RuleNginxProtocols, "nginx ssl_protocols leaves out TLSv1.3, which post-quantum key exchange needs"},
	{RuleHAProxyTLSVersion, "HAProxy TLS version options rule out TLS 1.3, which post-quantum key exchange needs"},
	{RuleCaddyProtocols, "Caddy tls protocols rule out TLS 1.3, which post-quantum key exchange needs"},
	{RuleGoMaxVersion, "Go tls.Config MaxVersion is below TLS 1.3, which post-quantum key exchange needs"},
}

// Sort orders findings by file, then line, then rule.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Rule < b.Rule
	})
}

// Counts returns how many findings have each status.
func Counts(fs []Finding) map[Status]int {
	c := map[Status]int{}
	for _, f := range fs {
		c[f.Status]++
	}
	return c
}
